// Package cli holds what every command of the kit shares: Options, tables,
// JSON as jq printed it, and how a command ends.
package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"unicode/utf8"
)

// Stdout is where commands print; tests replace it.
var Stdout io.Writer = os.Stdout

// table prints rows aligned like `column -t`: every column but the last is
// padded to its widest cell plus two spaces.
func Table(header []string, rows [][]string) {
	all := append([][]string{header}, rows...)
	width := map[int]int{}
	for _, r := range all {
		for i, c := range r {
			if n := utf8.RuneCountInString(c); n > width[i] {
				width[i] = n
			}
		}
	}
	for _, r := range all {
		var b strings.Builder
		for i, c := range r {
			b.WriteString(c)
			if i < len(r)-1 {
				b.WriteString(strings.Repeat(" ", width[i]-utf8.RuneCountInString(c)+2))
			}
		}
		fmt.Fprintln(Stdout, strings.TrimRight(b.String(), " "))
	}
}

// plain turns a value into maps, lists and scalars, so that JSON comes out
// with sorted keys, as OpenTofu and jq printed it.
func Plain(v any) any {
	data, err := Marshal(v)
	if err != nil {
		panic(err)
	}
	var out any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		panic(err)
	}
	return out
}

func Marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// printJSON prints a value as jq would: two spaces, sorted keys.
func PrintJSON(v any) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(Plain(v)); err != nil {
		panic(err)
	}
	Stdout.Write(b.Bytes())
}

// compactJSON is a value on one line with sorted keys.
func CompactJSON(v any) string {
	data, err := Marshal(Plain(v))
	if err != nil {
		panic(err)
	}
	return string(data)
}

// jqFilter runs a jq filter over a value, for `json <filter>`; jq is needed
// only then.
func JQFilter(v any, filter string) error {
	if _, err := exec.LookPath("jq"); err != nil {
		return Fail(2, "kit: json with a filter needs jq; without one it prints the whole model")
	}
	data, err := Marshal(Plain(v))
	if err != nil {
		return err
	}
	cmd := exec.Command("jq", filter)
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stdout = Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return &ExitError{Code: 1}
	}
	return nil
}

// Options are what every command takes before its name.
type Options struct {
	JSON bool
	Cmd  string
	Arg  string // the first argument after the command, "" when none
	Rest []string
	// Extra holds options with a value, Flags options without one.
	Extra map[string]string
	Flags map[string]bool
}

// parseOptions reads Options up to the command, as the bash commands did.
// known maps an option to whether it takes a value.
func ParseOptions(tool string, args []string, known map[string]bool, help string) (*Options, error) {
	o := &Options{Extra: map[string]string{}, Flags: map[string]bool{}}
	for len(args) > 0 {
		a := args[0]
		if a == "-h" || a == "--help" {
			fmt.Fprint(Stdout, help)
			return nil, &ExitError{Code: 0}
		}
		if !strings.HasPrefix(a, "-") {
			break
		}
		if a == "--json" {
			o.JSON = true
			args = args[1:]
			continue
		}
		takes, ok := known[a]
		if !ok {
			fmt.Fprint(os.Stderr, help)
			return nil, Fail(2, "%s: unknown option %s", tool, a)
		}
		if takes {
			if len(args) < 2 {
				return nil, Fail(2, "%s: %s needs a value", tool, a)
			}
			o.Extra[a] = args[1]
			args = args[2:]
		} else {
			o.Flags[a] = true
			args = args[1:]
		}
	}
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, help)
		return nil, &ExitError{Code: 2}
	}
	o.Cmd = args[0]
	o.Rest = args[1:]
	if len(o.Rest) > 0 {
		o.Arg = o.Rest[0]
	}
	return o, nil
}

// ExitError ends the program with a code; its message, if any, goes to stderr.
type ExitError struct {
	Code int
	Msg  string
}

func (e *ExitError) Error() string { return e.Msg }

// Fail is an ExitError with a message.
func Fail(code int, format string, args ...any) error {
	return &ExitError{Code: code, Msg: fmt.Sprintf(format, args...)}
}
