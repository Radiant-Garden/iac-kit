package kittest

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Radiant-Garden/iac-kit/internal/cli"
)

var update = flag.Bool("update", false, "rewrite the stored output of commands")

// Golden runs each line of calls (a file of "<options and command>" lines) in
// dir with main and compares what it prints, and its exit code, with the
// stored file. The stored text is read by hand once; -update rewrites it.
func Golden(t *testing.T, dir, calls, golden, name string, fixed []string, main func([]string) error) {
	t.Helper()
	data, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	wd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	abs, _ := os.Getwd()
	var b bytes.Buffer
	saved := cli.Stdout
	defer func() { cli.Stdout = saved }()
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fmt.Fprintf(&b, "$ kit %s %s\n", name, line)
		var out bytes.Buffer
		cli.Stdout = &out
		err := main(append(append([]string{}, fixed...), strings.Fields(line)...))
		code := 0
		var ee *cli.ExitError
		switch {
		case errors.As(err, &ee):
			code = ee.Code
			if ee.Msg != "" {
				out.WriteString(ee.Msg + "\n")
			}
		case err != nil:
			code = 1
			out.WriteString("kit: " + err.Error() + "\n")
		}
		text := strings.ReplaceAll(out.String(), abs+string(filepath.Separator), "")
		b.WriteString(strings.TrimRight(text, "\n") + "\n")
		fmt.Fprintf(&b, "[exit %d]\n\n", code)
	}
	if *update {
		if err := os.WriteFile(golden, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.String(); got != string(want) {
		gl, wl := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := 0; i < len(gl) && i < len(wl); i++ {
			if gl[i] != wl[i] {
				t.Fatalf("output differs from %s at line %d:\n got: %s\nwant: %s", filepath.Base(golden), i+1, gl[i], wl[i])
			}
		}
		t.Fatalf("output differs from %s in length: got %d lines, want %d", filepath.Base(golden), len(gl), len(wl))
	}
}
