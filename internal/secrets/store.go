package secrets

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A file with a SOPS mac is a SOPS file, whatever it is called. The pattern
// for git grep (ERE), and the same for a directory without git.
const markerERE = `(^sops_mac=|^[[:space:]]+"?mac"?: "?)ENC\[`

var reMarker = regexp.MustCompile(`(?m)(^sops_mac=|^[ \t\v\f\r]+"?mac"?: "?)ENC\[`)

// ReadResult is a directory with a .sops.yaml, as Sops needs it, and what
// could not be read.
type ReadResult struct {
	Store
	// InGit: the directory is read through git (else every file is listed,
	// and there are no dates).
	InGit bool
}

// UsageError is a reason nothing can be evaluated (exit status 2).
type UsageError struct{ Msg string }

func (e *UsageError) Error() string { return e.Msg }

// git runs git in dir. A submodule is not this repository; with
// submodule.recurse set, git grep would refuse to look at untracked files.
func git(dir string, args ...string) *exec.Cmd {
	cmd := exec.Command("git", append([]string{"-c", "submodule.recurse=false"}, args...)...)
	cmd.Dir = dir
	return cmd
}

// ReadStore lists the files under root (the directory of .sops.yaml), finds
// the SOPS files among them and, with git, when each value last changed.
// register is the register's path relative to root ("" when outside it): it
// is plain by design, so no rule in .sops.yaml is asked about it. warn gets
// what the caller should be told.
func ReadStore(root, register string, warn func(string)) (*ReadResult, error) {
	res := &ReadResult{Store: Store{Changed: map[string]map[string]string{}}}
	res.Content = func(path string) (string, bool) {
		data, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			return "", false
		}
		return TextContent(data)
	}
	names := func(raw []byte, exclude string) ([]string, error) {
		var out []string
		for _, p := range strings.Split(string(raw), "\x00") {
			p = strings.TrimPrefix(p, "./")
			if strings.Contains(p, "\n") {
				return nil, &UsageError{"a file name with a line break can't be read: " + p}
			}
			if p == "" || p == exclude {
				continue
			}
			if st, err := os.Stat(filepath.Join(root, p)); err == nil && st.Mode().IsRegular() {
				out = append(out, p)
			}
		}
		return out, nil
	}

	gitOut, gitErr := git(root, "rev-parse", "--is-inside-work-tree").CombinedOutput()
	res.InGit = gitErr == nil
	var err error
	if res.InGit {
		out, lerr := git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").Output()
		if lerr != nil {
			return nil, &UsageError{"git ls-files failed, so the files can't be listed"}
		}
		if res.Paths, err = names(out, register); err != nil {
			return nil, err
		}
		// --text: a file that .gitattributes calls binary is searched all the
		// same. Status 1 is "none found"; anything above is git failing, and
		// without this list an encrypted file outside the rules would go unseen.
		out, gerr := git(root, "grep", "-lzE", "--no-color", "--text", "--untracked", markerERE, "--", ".").Output()
		var ee *exec.ExitError
		if gerr != nil && !(errors.As(gerr, &ee) && ee.ExitCode() == 1) {
			return nil, &UsageError{"git grep failed, so the SOPS files can't be found"}
		}
		if res.Marked, err = names(out, ""); err != nil {
			return nil, err
		}
	} else {
		var all, marked []byte
		werr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			if d.IsDir() {
				if rel == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			all = append(append(all, rel...), 0)
			if data, err := os.ReadFile(path); err == nil && reMarker.Match(data) {
				marked = append(append(marked, rel...), 0)
			}
			return nil
		})
		if werr != nil {
			return nil, werr
		}
		if res.Paths, err = names(all, register); err != nil {
			return nil, err
		}
		if res.Marked, err = names(marked, ""); err != nil {
			return nil, err
		}
	}

	switch {
	case !res.InGit:
		why := strings.SplitN(strings.TrimSpace(string(gitOut)), "\n", 2)[0]
		if why == "" && gitErr != nil {
			why = gitErr.Error()
		}
		warn(fmt.Sprintf("git can't read %s (%s): files are listed without it, and there are no dates of the last change, so `checked` is not compared", root, why))
	case shallow(root):
		warn("shallow clone: no dates of the last change, so `checked` is not compared (fetch the full history)")
	default:
		var undated, why string
		for _, p := range res.Marked {
			if !strings.HasSuffix(p, ".env") && !strings.HasSuffix(p, ".yaml") && !strings.HasSuffix(p, ".yml") {
				continue
			}
			if git(root, "ls-files", "--error-unmatch", "--", p).Run() != nil {
				continue
			}
			dates, reason := changedOf(root, p)
			if dates == nil {
				undated += " " + p
				if why == "" {
					why = reason
				}
				continue
			}
			res.Changed[p] = dates
		}
		if undated != "" {
			warn(fmt.Sprintf("git blame failed (%s): no dates of the last change for%s, so `checked` is not compared there", why, undated))
		}
	}
	return res, nil
}

func shallow(root string) bool {
	out, err := git(root, "rev-parse", "--is-shallow-repository").Output()
	return err != nil || strings.TrimSpace(string(out)) != "false"
}

var (
	reDoubleKey = regexp.MustCompile(`^"([^"\\]|\\.)*"[ \t]*:`)
	reSingleKey = regexp.MustCompile(`^'([^']|'')*'[ \t]*:`)
	rePlainKey  = regexp.MustCompile(`:([ \t]|$)`)
	reListItem  = regexp.MustCompile(`^-([ \t]|$)`)
)

// changedOf gives per key the date of the newest commit that touched its
// lines. SOPS leaves the other values as they are when one changes, so this
// is the date the value itself last changed. The author's date, in the
// author's time zone: a rebase or an amend keeps it. YAML and dotenv only.
// --no-textconv: a diff driver that decrypts (as the SOPS manual sets one up)
// must not run here; the lines wanted are the encrypted ones.
func changedOf(root, path string) (map[string]string, string) {
	cmd := git(root, "blame", "--no-textconv", "--line-porcelain", "--", path)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, strings.SplitN(strings.TrimSpace(stderr.String()), "\n", 2)[0]
	}
	dotenv := strings.HasSuffix(path, ".env")
	newest := map[string]int64{}
	var t, when int64
	var key string
	for _, line := range strings.Split(string(out), "\n") {
		switch {
		case strings.HasPrefix(line, "author-time "):
			t, _ = strconv.ParseInt(strings.TrimPrefix(line, "author-time "), 10, 64)
		case strings.HasPrefix(line, "author-tz "):
			tz := strings.TrimPrefix(line, "author-tz ")
			sign := int64(1)
			if strings.HasPrefix(tz, "-") {
				sign = -1
			}
			var hh, mm int64
			if len(tz) >= 5 {
				hh, _ = strconv.ParseInt(tz[1:3], 10, 64)
				mm, _ = strconv.ParseInt(tz[3:5], 10, 64)
			}
			when = t + sign*(hh*3600+mm*60)
		case strings.HasPrefix(line, "\t"):
			line = line[1:]
			if dotenv {
				// As SOPS reads it: everything before the first "=".
				key = ""
				if !strings.HasPrefix(line, "#") {
					if i := strings.Index(line, "="); i > 0 {
						key = line[:i]
					}
				}
			} else {
				switch {
				case strings.HasPrefix(line, "#"):
					continue // a comment is no part of a value, and ends none
				case strings.HasPrefix(line, "---") || strings.HasPrefix(line, "..."):
					key = ""
				case line != "" && line[0] != ' ' && line[0] != '\t' && !reListItem.MatchString(line):
					// A top-level key; the lines below it, until the next one,
					// are its value (a list may start in the first column).
					if m := reDoubleKey.FindString(line); m != "" {
						k := strings.TrimRight(m[:len(m)-1], " \t")
						key = strings.ReplaceAll(k[1:len(k)-1], `\"`, `"`)
					} else if m := reSingleKey.FindString(line); m != "" {
						k := strings.TrimRight(m[:len(m)-1], " \t")
						key = strings.ReplaceAll(k[1:len(k)-1], "''", "'")
					} else if loc := rePlainKey.FindStringIndex(line); loc != nil {
						key = strings.TrimRight(line[:loc[0]], " \t")
					} else {
						key = ""
					}
				}
			}
			if key != "" && key != "sops" {
				if old, ok := newest[key]; !ok || when > old {
					newest[key] = when
				}
			}
		}
	}
	dates := map[string]string{}
	keys := make([]string, 0, len(newest))
	for k := range newest {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		dates[k] = time.Unix(newest[k], 0).UTC().Format("2006-01-02")
	}
	return dates, ""
}

// Unused lists the keys that nothing outside the SOPS files and the register
// mentions (also without a TF_VAR_ prefix): probably left over. A hint, not a
// rule: a search can't prove use. Only with git.
func Unused(root, register string, files map[string]File) []string {
	exclude := []string{}
	if register != "" {
		exclude = append(exclude, ":(exclude,literal)"+register)
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, p := range paths {
		exclude = append(exclude, ":(exclude,literal)"+p)
	}
	out := []string{}
	for _, p := range paths {
		for _, key := range files[p].Keys {
			args := append([]string{"grep", "-qwF", "--untracked", "-e", key, "-e", strings.TrimPrefix(key, "TF_VAR_"), "--", "."}, exclude...)
			if git(root, args...).Run() != nil {
				out = append(out, key)
			}
		}
	}
	return out
}
