package secrets

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/source"
)

// Store is what Sops needs to know of a directory with a .sops.yaml. It reads
// no file itself: Content gives a file's text, so tests can pass contents.
type Store struct {
	// Config is .sops.yaml, read, with what reading it found (a key twice:
	// SOPS refuses the file).
	Config         *source.Node
	ConfigProblems []source.Problem
	// Paths: every file under the directory of .sops.yaml, relative to it.
	Paths []string
	// Marked: files among Paths that carry SOPS metadata (a mac), whatever
	// their name.
	Marked []string
	// Content of a file; ok is false when it can't be read as text.
	Content func(path string) (text string, ok bool)
	// Changed: path => key => the date the value last changed.
	Changed map[string]map[string]string
}

// What SOPS writes into a file when it encrypts only some values on purpose.
var sopsSettings = []string{
	"encrypted_regex", "unencrypted_regex", "encrypted_suffix", "unencrypted_suffix",
	"encrypted_comment_regex", "unencrypted_comment_regex",
}

var (
	reDotenvLine = regexp.MustCompile(`(?m)^([^#=\r\n][^=\r\n]*)=([^\r\n]*)\r?$`)
	reDotenvRecp = regexp.MustCompile(`^sops_(key_groups__list_[0-9]+__map_)?age__list_[0-9]+__map_recipient$`)
	reEnvFile    = regexp.MustCompile(`\.env$`)
	reYAMLFile   = regexp.MustCompile(`\.(ya?ml|json)$`)
)

type sopsRule struct {
	shapeOK    bool
	pathRegex  *string
	re         *regexp.Regexp
	regexOK    bool
	recipients []string
}

// a value of a key: the text of a dotenv value, or a YAML node.
type sopsValue struct {
	text string
	node *source.Node
}

type sopsDoc struct {
	encrypted  bool
	settings   map[string]*string
	recipients []string
	keys       []string // sorted, without sops / sops_*
	values     map[string][]sopsValue
}

// Sops reads SOPS files without decrypting them: SOPS encrypts values only,
// so key names and recipients are plain text. It gives the files with their
// keys and recipients, and the inventory the register is checked against;
// the rules that only make sense for SOPS go into set. Formats: dotenv (*.env)
// and YAML or JSON (*.yaml, *.yml, *.json); keys are the top-level keys, and
// a nested structure counts as one key. Recipients are compared for age only.
func Sops(st Store, set *rule.Set) (map[string]File, []Entry) {
	// ── .sops.yaml ──────────────────────────────────────────────────────────
	rawRules := st.Config.Get("creation_rules")
	rulesIsList := rawRules.IsSeq()
	var config []rule.Item
	for _, p := range st.ConfigProblems {
		if p.Rule != "read.ambiguous" {
			config = append(config, rule.Item{Text: rule.Describe(p), Line: p.Line})
		}
	}
	if !rawRules.IsNull() && !rulesIsList {
		config = append(config, at("creation_rules must be a list", nil))
	}
	var rules []sopsRule
	if rulesIsList {
		for i, r := range rawRules.Items {
			pr := r.Get("path_regex")
			regexText := pr.IsNull() || (pr.Kind != source.Map && pr.Kind != source.Seq)
			sr := sopsRule{shapeOK: r.IsMap() && regexText}
			if s := pr.Str(); s != nil && *s != "" {
				sr.pathRegex = s
			}
			// With key groups SOPS ignores a rule's own `age`, so the groups'
			// recipients are the rule's, also when they hold no age recipient.
			var recipients []string
			if groups := splat(r.Get("key_groups")); len(groups) > 0 {
				for _, g := range groups {
					for _, a := range splat(g.Get("age")) {
						recipients = append(recipients, deref(a.Str()))
					}
				}
			} else {
				var age string
				if a := r.Get("age"); a.IsSeq() {
					var parts []string
					for _, it := range a.Items {
						parts = append(parts, deref(it.Str()))
					}
					age = strings.Join(parts, ",")
				} else {
					age = deref(a.Str())
				}
				for _, s := range strings.Split(age, ",") {
					recipients = append(recipients, strings.TrimSpace(s))
				}
			}
			sr.recipients = sortedSet(recipients, true)
			sr.regexOK = true
			if sr.pathRegex != nil {
				re, err := regexp.Compile(*sr.pathRegex)
				sr.re, sr.regexOK = re, err == nil
			}
			if !sr.shapeOK {
				config = append(config, at("creation_rules["+itoa(i)+"] must be a map, with a text as path_regex", nil))
			}
			rules = append(rules, sr)
		}
		for _, r := range rules {
			if !r.regexOK {
				config = append(config, at("path_regex is not a regular expression (RE2): "+*r.pathRegex, nil))
			}
		}
	}

	// A rule without path_regex matches every file. It still decides the
	// recipients of an encrypted file, but it does not say "this file must be
	// encrypted". .sops.yaml itself is never one, whatever a rule says.
	matches := func(r sopsRule, path string) bool {
		if r.pathRegex == nil {
			return true
		}
		return r.re != nil && r.re.MatchString(path)
	}
	var mustEncrypt []string
	for _, path := range st.Paths {
		if path == ".sops.yaml" {
			continue
		}
		for _, r := range rules {
			if r.pathRegex != nil && matches(r, path) {
				mustEncrypt = append(mustEncrypt, path)
				break
			}
		}
	}
	candidates := sortedSet(append(slices.Clone(mustEncrypt), st.Marked...), false)
	format := map[string]string{}
	for _, path := range candidates {
		switch {
		case reEnvFile.MatchString(path):
			format[path] = "dotenv"
		case reYAMLFile.MatchString(path):
			format[path] = "yaml"
		default:
			format[path] = "other"
		}
	}

	// ── Read the files ──────────────────────────────────────────────────────
	docs := map[string]*sopsDoc{}
	why := map[string]string{}
	for _, path := range candidates {
		if format[path] == "other" {
			continue
		}
		content, ok := st.Content(path)
		if !ok {
			continue
		}
		var d *sopsDoc
		if format[path] == "dotenv" {
			d = readDotenv(content)
		} else {
			d, why[path] = readYAML(path, content)
		}
		if d != nil {
			docs[path] = d
		}
	}

	var encrypted []string
	for _, path := range candidates {
		if d, ok := docs[path]; ok && d.encrypted {
			encrypted = append(encrypted, path)
		}
	}
	files := map[string]File{}
	var inventory []Entry
	var plain, noRule, recips []rule.Item
	for _, path := range encrypted {
		d := docs[path]
		byComment := d.settings["encrypted_comment_regex"] != nil || d.settings["unencrypted_comment_regex"] != nil
		var secret, left []string
		for _, k := range d.keys {
			meant := d.meant(k)
			hasEnc, isPlain := false, false
			for _, v := range d.values[k] {
				e, pl := d.look(v)
				hasEnc, isPlain = hasEnc || e, isPlain || pl
			}
			if byComment || meant || hasEnc {
				secret = append(secret, k)
			} else {
				left = append(left, k)
			}
			if !byComment && meant && isPlain {
				plain = append(plain, at(path+": "+k, nil))
			}
		}
		files[path] = File{Format: format[path], Keys: nonNil(secret), Plain: nonNil(left), Recipients: d.recipients}
		for _, k := range secret {
			e := Entry{Key: k, Location: path, Update: strp("sops edit " + path)}
			if c, ok := st.Changed[path][k]; ok {
				e.Changed = strp(c)
			}
			inventory = append(inventory, e)
		}
		// SOPS takes the first rule that matches.
		var first *sopsRule
		for i := range rules {
			if matches(rules[i], path) {
				first = &rules[i]
				break
			}
		}
		if first == nil {
			noRule = append(noRule, at(path, nil))
		} else if len(first.recipients) > 0 && !slices.Equal(d.recipients, first.recipients) {
			recips = append(recips, at(path, nil))
		}
	}

	var unsupported, unreadable, unencrypted []rule.Item
	for _, path := range candidates {
		if format[path] == "other" {
			unsupported = append(unsupported, at(path, nil))
		} else if _, ok := docs[path]; !ok {
			text := path
			if why[path] != "" {
				text += " (" + why[path] + ")"
			}
			unreadable = append(unreadable, at(text, nil))
		}
	}
	for _, path := range mustEncrypt {
		if _, ok := docs[path]; ok && format[path] != "other" && !slices.Contains(encrypted, path) {
			unencrypted = append(unencrypted, at(path, nil))
		}
	}
	set.Report(ruleSopsConfig, config...)
	set.Report(ruleSopsUnsupported, unsupported...)
	set.Report(ruleSopsUnreadable, unreadable...)
	set.Report(ruleSopsUnencrypted, unencrypted...)
	set.Report(ruleSopsNoRule, noRule...)
	set.Report(ruleSopsRecipients, recips...)
	set.Report(ruleSopsPlain, plain...)
	return files, inventory
}

// readDotenv reads a dotenv file as SOPS does: the key is everything before
// the first `=` of a line that is no comment (so `export NAME` is a key).
// Windows line ends are cut. A key twice is two values; each is checked.
func readDotenv(content string) *sopsDoc {
	d := &sopsDoc{settings: map[string]*string{}, values: map[string][]sopsValue{}}
	all := map[string][]string{}
	for _, m := range reDotenvLine.FindAllStringSubmatch(content, -1) {
		all[m[1]] = append(all[m[1]], m[2])
	}
	_, d.encrypted = all["sops_mac"]
	for _, s := range sopsSettings {
		if v, ok := all["sops_"+s]; ok {
			d.settings[s] = strp(v[0])
		}
	}
	var recipients []string
	for k, vs := range all {
		if reDotenvRecp.MatchString(k) {
			recipients = append(recipients, vs[0])
		}
		if !strings.HasPrefix(k, "sops_") {
			d.keys = append(d.keys, k)
			for _, v := range vs {
				d.values[k] = append(d.values[k], sopsValue{text: v})
			}
		}
	}
	d.recipients = sortedSet(recipients, false)
	slices.Sort(d.keys)
	return d
}

// readYAML reads a YAML or JSON file; nil when it is none, or no map, or
// when reading it would leave values unchecked: a key stated twice (only one
// of the values would be looked at), a second document, a merge key. The
// text says why, when there is more to say than that it is no YAML.
func readYAML(path, content string) (*sopsDoc, string) {
	root, problems := source.ParseYAMLOrJSON(path, []byte(content))
	for _, p := range problems {
		// A bare yes or 007 is the file's business: SOPS writes what it reads.
		if p.Rule == "read.ambiguous" {
			continue
		}
		if p.Rule == "read" {
			return nil, strings.TrimPrefix(p.Text, path+": ")
		}
		return nil, rule.Describe(p)
	}
	if !root.IsMap() {
		return nil, ""
	}
	d := &sopsDoc{settings: map[string]*string{}, values: map[string][]sopsValue{}}
	sops := root.Get("sops")
	d.encrypted = !sops.Get("mac").IsNull()
	for _, s := range sopsSettings {
		d.settings[s] = sops.Get(s).Str()
	}
	recipient := func(a *source.Node) string {
		if s := a.Get("recipient").Str(); s != nil {
			return *s
		}
		return "?"
	}
	var recipients []string
	for _, a := range splat(sops.Get("age")) {
		recipients = append(recipients, recipient(a))
	}
	for _, g := range splat(sops.Get("key_groups")) {
		for _, a := range splat(g.Get("age")) {
			recipients = append(recipients, recipient(a))
		}
	}
	d.recipients = sortedSet(recipients, false)
	for i, k := range root.Keys {
		if k.Text == "sops" {
			continue
		}
		if _, dup := d.values[k.Text]; !dup {
			d.keys = append(d.keys, k.Text)
		}
		d.values[k.Text] = []sopsValue{{node: root.Vals[i]}}
	}
	slices.Sort(d.keys)
	return d, ""
}

// meant says whether a key is meant to be encrypted. SOPS takes the first of
// these settings that the file has; without any, all keys but those with the
// suffix _unencrypted. A setting that is no regular expression counts as
// meaning every key.
func (d *sopsDoc) meant(k string) bool {
	if s := d.settings["encrypted_regex"]; s != nil {
		re, err := regexp.Compile(*s)
		return err != nil || re.MatchString(k)
	}
	if s := d.settings["unencrypted_regex"]; s != nil {
		re, err := regexp.Compile(*s)
		return err != nil || !re.MatchString(k)
	}
	if s := d.settings["encrypted_suffix"]; s != nil {
		return strings.HasSuffix(k, *s)
	}
	return !strings.HasSuffix(k, d.unencryptedSuffix())
}

func (d *sopsDoc) unencryptedSuffix() string {
	if s := d.settings["unencrypted_suffix"]; s != nil {
		return *s
	}
	return "_unencrypted"
}

// look says whether a value has an encrypted value (ENC[...]) at any depth,
// and whether it has a plain one: a text that is not ENC[...] (SOPS leaves an
// empty one as it is), a number or a boolean. Below a key meant to be
// encrypted a nested key can still be exempt, by unencrypted_regex or, where
// the suffix decides, by the suffix; such a structure is not looked into.
func (d *sopsDoc) look(v sopsValue) (hasEncrypted, plain bool) {
	if v.node == nil {
		enc := strings.HasPrefix(v.text, "ENC[")
		return enc, v.text != "" && !enc
	}
	n := v.node
	skip := (n.IsMap() || n.IsSeq()) && d.settings["encrypted_regex"] == nil &&
		(d.settings["unencrypted_regex"] != nil || (d.settings["encrypted_suffix"] == nil && keyEndsWith(n, d.unencryptedSuffix())))
	var walk func(n *source.Node)
	walk = func(n *source.Node) {
		switch n.Kind {
		case source.Map:
			for _, c := range n.Vals {
				walk(c)
			}
		case source.Seq:
			for _, c := range n.Items {
				walk(c)
			}
		case source.String:
			if strings.HasPrefix(n.Text, "ENC[") {
				hasEncrypted = true
			} else if n.Text != "" && !skip {
				plain = true
			}
		case source.Int, source.Float, source.Bool:
			if !skip {
				plain = true
			}
		}
	}
	walk(n)
	return hasEncrypted, plain
}

func keyEndsWith(n *source.Node, suffix string) bool {
	switch n.Kind {
	case source.Map:
		for i, k := range n.Keys {
			if strings.HasSuffix(k.Text, suffix) || keyEndsWith(n.Vals[i], suffix) {
				return true
			}
		}
	case source.Seq:
		for _, c := range n.Items {
			if keyEndsWith(c, suffix) {
				return true
			}
		}
	}
	return false
}

// sortedSet sorts and removes repeats; compact also drops empty texts.
func sortedSet(xs []string, compact bool) []string {
	out := []string{}
	for _, x := range xs {
		if (compact && x == "") || slices.Contains(out, x) {
			continue
		}
		out = append(out, x)
	}
	slices.Sort(out)
	return out
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

// TextContent is how a file's bytes become text: as OpenTofu's file() read
// them, valid UTF-8 or nothing.
func TextContent(data []byte) (string, bool) {
	if !utf8.Valid(data) {
		return "", false
	}
	return string(data), true
}
