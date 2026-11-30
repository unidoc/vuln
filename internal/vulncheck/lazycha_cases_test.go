// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// UniDoc fork: the cases where the lazy CHA route of callGraph gives a
// different result from the upstream route, pinned for both routes, and a
// check that internal/chautil/lazy.go is still the x/tools copy.
//
// The routes differ only through functions that ssautil.AllFunctions does
// not list. In a library package, entryPoints takes every exported method of
// every type, including the exported methods of an unexported type that is
// never converted to an interface; AllFunctions leaves those out, and so the
// functions only they refer to. The CHA graph gives such functions no
// outgoing edges. The lazy route resolves their call sites, so it finds calls
// the upstream route misses.

package vulncheck

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/vuln/internal/testenv"
	"golang.org/x/vuln/internal/web"
)

// unlistedLib is a library whose only path to language.Parse (GO-2021-0113)
// is an interface call in an exported method of an unexported type.
const unlistedLib = `package lib

import "golang.org/x/text/language"

type parser interface{ parse(s string) }

// impl is converted to parser in New, so it is a runtime type and
// ssautil.AllFunctions lists impl.parse.
type impl struct{}

func (impl) parse(s string) { _, _ = language.Parse(s) }

// server is unexported and never converted to an interface:
// ssautil.AllFunctions does not list (*server).Handle, but entryPoints takes
// it as an entry point.
type server struct{ p parser }

func New() *server { return &server{p: impl{}} }

func (s *server) Handle(x string) { s.p.parse(x) }
`

// unlistedKeep puts impl.parse in the slice through a method expression,
// without calling it. Under the upstream route, and the lazy route before
// it resolved every slice function, it changed the lazy route's result.
const unlistedKeep = `
func Keep() any { return impl.parse }
`

// convertInUnlistedLib is a library whose only implementation of parser is
// converted to the interface only inside an exported method of an unexported
// type, which AllFunctions does not list.
const convertInUnlistedLib = `package lib

import "golang.org/x/text/language"

type parser interface{ parse(s string) }

type impl struct{}

func (impl) parse(s string) { _, _ = language.Parse(s) }

type server struct{}

func New() *server { return &server{} }

func (s *server) Handle(x string) {
	var p parser = impl{}
	p.parse(x)
}
`

// closureLib is a library whose only path to language.Parse is a call of a
// function value, made in a listed function, Run. The value is a closure made
// in an exported method of an unexported type, which AllFunctions does not
// list, and so it does not list the closure either.
const closureLib = `package lib

import "golang.org/x/text/language"

type server struct{}

var hook func(string)

func New() *server { return &server{} }

func (s *server) Register() { hook = func(x string) { _, _ = language.Parse(x) } }

func Run(x string) {
	if hook != nil {
		hook(x)
	}
}
`

// writeTestModule writes a module example.com/lib with lib.go in a fresh
// directory. Its go.sum is the one of the test module that has the same
// golang.org/x/text version.
func writeTestModule(t *testing.T, src string) string {
	t.Helper()
	dir := t.TempDir()
	sum, err := os.ReadFile(filepath.Join("..", "..", "cmd", "govulncheck", "testdata", "common", "modules", "vuln", "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"go.mod": "module example.com/lib\n\ngo 1.18\n\nrequire golang.org/x/text v0.3.0\n",
		"go.sum": string(sum),
		"lib.go": src,
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// routeOutcome is "edge=<an edge from caller to callee in the final graph> |
// GO-2021-0113=<called|imported|absent>".
func routeOutcome(run *lazyCHARun, caller, callee string) string {
	edge := false
	for _, e := range run.Edges {
		if strings.HasPrefix(e, caller+" @") && strings.HasSuffix(e, "-> "+callee) {
			edge = true
		}
	}
	finding := "absent"
	for _, f := range run.Findings {
		if !strings.Contains(f, `"GO-2021-0113"`) {
			continue
		}
		if strings.Contains(f, `"function":"Parse"`) {
			finding = "called"
		} else if finding == "absent" {
			finding = "imported"
		}
	}
	return fmt.Sprintf("edge=%v | GO-2021-0113=%s", edge, finding)
}

func TestLazyCHAUnlistedFunctions(t *testing.T) {
	if testing.Short() {
		t.Skip("loads a module in several processes")
	}
	dbDir, err := filepath.Abs(filepath.Join("..", "..", "cmd", "govulncheck", "testdata", "common", "vulndb-v1"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := web.URLFromFilePath(dbDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                   string
		src                    string
		caller, callee         string
		wantUpstream, wantLazy string
	}{
		// The upstream route gives (*server).Handle no edges, so it misses
		// the call. The lazy route resolves it, with or without Keep.
		{
			name:         "interface_call_in_unlisted_method",
			src:          unlistedLib,
			caller:       "(*example.com/lib.server).Handle",
			callee:       "(example.com/lib.impl).parse",
			wantUpstream: "edge=false | GO-2021-0113=imported",
			wantLazy:     "edge=true | GO-2021-0113=called",
		},
		{
			name:         "interface_call_in_unlisted_method_with_Keep",
			src:          unlistedLib + unlistedKeep,
			caller:       "(*example.com/lib.server).Handle",
			callee:       "(example.com/lib.impl).parse",
			wantUpstream: "edge=false | GO-2021-0113=imported",
			wantLazy:     "edge=true | GO-2021-0113=called",
		},
		// The conversion to parser in Handle still makes impl a runtime
		// type, since the SSA build makes every method of a package-level
		// type, so AllFunctions lists impl.parse and the lazy route finds it.
		{
			name:         "conversion_only_in_unlisted_method",
			src:          convertInUnlistedLib,
			caller:       "(*example.com/lib.server).Handle",
			callee:       "(example.com/lib.impl).parse",
			wantUpstream: "edge=false | GO-2021-0113=imported",
			wantLazy:     "edge=true | GO-2021-0113=called",
		},
		// The closure is in the slice of both routes, but it is a callee
		// candidate for Run's call only in the lazy route, whose lazy CHA
		// is built over the slice rather than over the AllFunctions list.
		{
			name:         "unlisted_closure_called_from_listed_function",
			src:          closureLib,
			caller:       "example.com/lib.Run",
			callee:       "(*example.com/lib.server).Register$1",
			wantUpstream: "edge=false | GO-2021-0113=imported",
			wantLazy:     "edge=true | GO-2021-0113=called",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeTestModule(t, tc.src)
			upstream := runLazyCHAHelper(t, dir, db.String(), false)
			if upstream.LoadError != "" {
				t.Fatalf("load: %s", upstream.LoadError)
			}
			lazy := runLazyCHAHelper(t, dir, db.String(), true)
			if got := routeOutcome(upstream, tc.caller, tc.callee); got != tc.wantUpstream {
				t.Errorf("upstream route:\n got  %s\n want %s", got, tc.wantUpstream)
			}
			if got := routeOutcome(lazy, tc.caller, tc.callee); got != tc.wantLazy {
				t.Errorf("lazy route:\n got  %s\n want %s", got, tc.wantLazy)
			}
			if t.Failed() {
				for _, e := range lazy.Edges {
					if strings.Contains(e, "example.com/lib") {
						t.Logf("lazy edge: %s", e)
					}
				}
			}
		})
	}
}

// TestChautilInStep checks that internal/chautil/lazy.go, apart from the
// fork's paragraph, is the go/callgraph/internal/chautil/lazy.go of the
// x/tools version in go.mod, which cha.CallGraph and VTA use.
func TestChautilInStep(t *testing.T) {
	testenv.NeedsGoBuild(t)
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "golang.org/x/tools").Output()
	if err != nil {
		t.Fatal(err)
	}
	toolsDir := strings.TrimSpace(string(out))
	upstream, err := os.ReadFile(filepath.Join(toolsDir, "go", "callgraph", "internal", "chautil", "lazy.go"))
	if err != nil {
		t.Fatal(err)
	}
	fork, err := os.ReadFile(filepath.Join("..", "chautil", "lazy.go"))
	if err != nil {
		t.Fatal(err)
	}
	// Drop the fork's paragraph: from "//\n// UniDoc fork:" up to the line
	// before "\npackage chautil".
	start := bytes.Index(fork, []byte("//\n// UniDoc fork:"))
	end := bytes.Index(fork, []byte("\npackage chautil"))
	if start < 0 || end < start {
		t.Fatal("the fork's paragraph was not found in internal/chautil/lazy.go")
	}
	fork = append(fork[:start:start], fork[end+1:]...)
	if !bytes.Equal(fork, upstream) {
		t.Errorf("internal/chautil/lazy.go is not the copy of %s/go/callgraph/internal/chautil/lazy.go; copy it again", toolsDir)
	}
}
