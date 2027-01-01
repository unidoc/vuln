// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"golang.org/x/vuln/internal/web"
)

// routeOutput is what one run of the govulncheck binary gave.
type routeOutput struct {
	code           int
	stdout, stderr string
}

// TestStreamCommand runs the govulncheck binary on the modules of
// testdata/common with the lazy route and with the streaming route, and
// compares the exit status and the output. A program that does not
// compile must end both with an error and without findings or a verdict.
func TestStreamCommand(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping test that uses internet in short mode")
	}
	common, err := filepath.Abs(filepath.Join("testdata", "common"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := web.URLFromFilePath(filepath.Join(common, "vulndb-v1"))
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "govulncheck")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("building govulncheck: %v\n%s", err, out)
	}
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOVULNCHECK_") {
			env = append(env, kv)
		}
	}
	run := func(t *testing.T, route, dir string, args ...string) routeOutput {
		t.Helper()
		cmd := exec.Command(bin, append([]string{"-db", db.String(), "-C", dir}, args...)...)
		cmd.Env = append(env[:len(env):len(env)], route+"=1")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		out := routeOutput{}
		if err := cmd.Run(); err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatal(err)
			}
			out.code = exit.ExitCode()
		}
		out.stdout, out.stderr = stdout.String(), stderr.String()
		return out
	}
	both := func(t *testing.T, dir string, args ...string) (lazy, stream routeOutput) {
		t.Helper()
		return run(t, "GOVULNCHECK_LAZY_CHA", dir, args...), run(t, "GOVULNCHECK_STREAM", dir, args...)
	}
	mod := func(name string) string { return filepath.Join(common, "modules", filepath.FromSlash(name)) }

	// Scans that succeed: the routes must agree to the byte.
	for _, c := range []struct {
		name, module string
		code         int    // of the text scan
		text         string // in the text scan's output
	}{
		{"called", "vuln", 3, "Your code is affected by 2 vulnerabilities"},
		{"called from a subdirectory", "vuln/subdir", 3, "Your code is affected by 2 vulnerabilities"},
		{"imported, not called", "informational", 0, "your code doesn't appear to call"},
		{"no vulnerable import", "novuln", 0, "No vulnerabilities found."},
		{"vendor directory", "vendored", 3, "Your code is affected by"},
		{"replace directive", "replace", 3, "Your code is affected by"},
		{"several entry points", "multientry", 3, "Your code is affected by"},
		{"vulnerable module", "wholemodvuln", 3, "Your code is affected by"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			for _, args := range [][]string{
				{"./..."},
				{"-show", "verbose", "./..."},
				{"-show", "traces", "./..."},
				{"-format", "json", "./..."},
				{"-format", "sarif", "./..."},
				{"-format", "openvex", "./..."},
			} {
				lazy, stream := both(t, mod(c.module), args...)
				format := ""
				if args[0] == "-format" {
					format = args[1]
				}
				text := format == ""
				wantCode := 0
				if text {
					wantCode = c.code
				}
				name := strings.Join(args, " ")
				if lazy.code != wantCode || stream.code != wantCode {
					t.Errorf("%s: exit status %d in the lazy route and %d in the streaming route, want %d\n%s%s", name, lazy.code, stream.code, wantCode, lazy.stderr, stream.stderr)
				}
				if text && !strings.Contains(lazy.stdout, c.text) {
					t.Errorf("%s: the lazy route's output lacks %q:\n%s", name, c.text, lazy.stdout)
				}
				if format == "json" && c.code == 3 != strings.Contains(lazy.stdout, `"function"`) {
					t.Errorf("%s: a called function in the lazy route's output: %v, want %v", name, !(c.code == 3), c.code == 3)
				}
				if format == "openvex" {
					// The document's id is a hash of it and its timestamps.
					continue
				}
				if format == "json" {
					// The order of the messages differs from run to run
					// of one route.
					lazy.stdout, stream.stdout = sortedMessages(t, lazy.stdout), sortedMessages(t, stream.stdout)
				}
				if lazy.stdout != stream.stdout {
					t.Errorf("%s: the output of the routes differs.\nlazy:\n%s\nstreaming:\n%s", name, lazy.stdout, stream.stdout)
				}
				if lazy.stderr != stream.stderr {
					t.Errorf("%s: the errors of the routes differ.\nlazy:\n%s\nstreaming:\n%s", name, lazy.stderr, stream.stderr)
				}
			}
		})
	}

	// Scans of programs that do not compile, with errors that the go
	// command does not report when it lists the packages.
	const typeError = "\nfunc doesNotCompile() int { return \"\" }\n"
	const syntaxError = "\nfunc doesNotParse() { return ( }\n"
	for _, c := range []struct {
		name, module, file, broken string
	}{
		{"type error, called", "vuln", "vuln.go", typeError},
		{"syntax error, called", "vuln", "vuln.go", syntaxError},
		{"type error, imported, not called", "informational", "vuln.go", typeError},
		{"type error, no vulnerable import", "novuln", "main.go", typeError},
		{"syntax error, no vulnerable import", "novuln", "main.go", syntaxError},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.CopyFS(dir, os.DirFS(mod(c.module))); err != nil {
				t.Fatal(err)
			}
			f, err := os.OpenFile(filepath.Join(dir, c.file), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(c.broken); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"./..."}, {"-show", "verbose", "./..."}, {"-format", "json", "./..."}} {
				name := strings.Join(args, " ")
				lazy, stream := both(t, dir, args...)
				for _, r := range []struct {
					route string
					out   routeOutput
				}{{"lazy", lazy}, {"streaming", stream}} {
					if r.out.code != 1 {
						t.Errorf("%s: exit status %d in the %s route, want 1", name, r.out.code, r.route)
					}
					if !strings.Contains(r.out.stderr, "govulncheck: loading packages:") || !strings.Contains(r.out.stderr, c.file) {
						t.Errorf("%s: the %s route's error is not one of loading the file:\n%s", name, r.route, r.out.stderr)
					}
					for _, verdict := range []string{"Vulnerability #", "No vulnerabilities found", "Your code is affected", "doesn't appear to call", `"finding"`, `"osv"`} {
						if strings.Contains(r.out.stdout, verdict) {
							t.Errorf("%s: the %s route's output has %q:\n%s", name, r.route, verdict, r.out.stdout)
						}
					}
				}
				if lazy.stdout != stream.stdout {
					t.Errorf("%s: the output of the routes differs.\nlazy:\n%s\nstreaming:\n%s", name, lazy.stdout, stream.stdout)
				}
			}
		})
	}
}

// sortedMessages returns the JSON messages of out, one on a line, sorted.
func sortedMessages(t *testing.T, out string) string {
	t.Helper()
	var msgs []string
	dec := json.NewDecoder(strings.NewReader(out))
	for {
		var m json.RawMessage
		if err := dec.Decode(&m); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("output that is not JSON: %v\n%s", err, out)
		}
		var b bytes.Buffer
		if err := json.Compact(&b, m); err != nil {
			t.Fatal(err)
		}
		msgs = append(msgs, b.String())
	}
	sort.Strings(msgs)
	return strings.Join(msgs, "\n")
}
