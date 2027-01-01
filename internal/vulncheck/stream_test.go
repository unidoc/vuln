// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
	"golang.org/x/vuln/internal/testenv"
)

// streamDiffDirs is a list of further module directories for
// TestStreamDifferential, separated by the OS's path list separator.
const streamDiffDirs = "GOVULNCHECK_STREAM_DIFF_DIRS"

// TestStreamDifferential compares the routes of the symbol scan on the
// test modules of cmd/govulncheck, the libraries of
// TestLazyCHAUnlistedFunctions and the modules in
// GOVULNCHECK_STREAM_DIFF_DIRS: the upstream route, the lazy CHA route and
// the streaming route.
//
// Each module is scanned twice: with all its packages as top packages,
// and with its main packages only. With all of them most exported
// functions are entry points, and few functions are reached only through
// the calls the routes find; with the main packages the calls decide.
//
// Compared are the functions that a function reachable from the entry
// points calls, which vulnerable symbols are matched against, and the
// results of the scan (vulnerable symbols, entry points and the calls of
// the traces) when every symbol is vulnerable. What an in-memory route
// has and the streaming route lacks is something the streaming route
// could miss, and is an error.
func TestStreamDifferential(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	testdata, err := filepath.Abs(filepath.Join("..", "..", "cmd", "govulncheck", "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	dirs, err := filepath.Glob(filepath.Join(testdata, "*", "modules", "*"))
	if err != nil {
		t.Fatal(err)
	}
	names := make(map[string]string)
	for _, d := range dirs {
		rel, _ := filepath.Rel(testdata, d)
		names[d] = strings.ReplaceAll(rel, string(filepath.Separator), "_")
	}
	for name, src := range map[string]string{
		"unlisted": unlistedLib, "unlistedKeep": unlistedLib + unlistedKeep,
		"convertInUnlisted": convertInUnlistedLib, "closure": closureLib,
	} {
		d := writeTestModule(t, src)
		dirs = append(dirs, d)
		names[d] = "case_" + name
	}
	if extra := os.Getenv(streamDiffDirs); extra != "" {
		for _, d := range filepath.SplitList(extra) {
			dirs = append(dirs, d)
			names[d] = "extra_" + filepath.Base(d)
		}
	}
	ran, ranMain, total := 0, 0, 0
	for _, dir := range dirs {
		t.Run(names[dir], func(t *testing.T) {
			all := []string{"./..."}
			graph := NewPackageGraph(runtime.Version())
			if err := graph.LoadPackagesAndMods(&packages.Config{Dir: dir}, nil, all, true); err != nil {
				t.Skipf("not analysed: %v", err)
			}
			if len(graph.TopPkgs()) == 0 {
				t.Skip("not analysed: no packages")
			}
			compare := func(t *testing.T, patterns []string) int {
				up := runInMemory(t, dir, patterns, "upstream")
				lazy := runInMemory(t, dir, patterns, "lazy")
				stream := runStream(t, dir, patterns)
				t.Logf("functions called from the entry points: upstream %d, lazy %d, streaming %d", len(up.reach), len(lazy.reach), len(stream.reach))
				t.Logf("lazy route, with the dependencies vulnerable: %v; with everything vulnerable: %v", lazy.dep, lazy.all)
				// What only the streaming route has is logged: the lazy
				// route offers more callees than the upstream one, and
				// the streaming route follows the lazy one, with types
				// that are identical always taken for one.
				compareRoutes(t, "upstream", up, stream, false)
				compareRoutes(t, "lazy", lazy, stream, false)
				return len(up.reach)
			}
			t.Run("all", func(t *testing.T) {
				total += compare(t, all)
				ran++
			})
			mains, others := mainPackages(t, dir, all)
			if len(mains) == 0 || !others {
				return // the same scan
			}
			t.Run("main", func(t *testing.T) {
				compare(t, mains)
				ranMain++
			})
		})
	}
	t.Logf("%d modules, %d of them also from their main packages only", ran, ranMain)
	if !t.Failed() && (ran == 0 || total == 0 || ranMain == 0) {
		t.Errorf("the differential test compared too little: %d modules, %d from the main packages only, %d functions", ran, ranMain, total)
	}
}

// TestVTAFlowInStep checks that the VTA of the x/tools version in go.mod is
// still the one internal/vtaflow (its flow rules) and stream_solve.go (its
// propagation, its flows at call sites and its resolution of callees) were
// written from. When it fails, carry the upstream changes over and update
// the hashes.
func TestVTAFlowInStep(t *testing.T) {
	testenv.NeedsGoBuild(t)
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "golang.org/x/tools").Output()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(strings.TrimSpace(string(out)), "go", "callgraph", "vta")
	for name, want := range map[string]string{
		"graph.go":       "7a9feb27dd8161f3fe71ef70241b642636d3902a1e4ca5d07f34a600bf21a452",
		"utils.go":       "604d0ddb6180450bdac0b3fdf642c7dd8c6d741c2a1233735f345a0c42033b0a",
		"vta.go":         "e224684fffe1dc2331e59a9d6680b08bc00477556ac86ce3ac5140ed0b94d950",
		"propagation.go": "ded53866895c60d3191ca643723c630354bb1636b0852c20ead1f39a877760b9",
		"initial.go":     "b6c931eba5def19961f3bb5a31b93f123033068309384d679a59a32f5a965143",
		// How an instance gets its own copies of the types its generic
		// function declares, which keyer.instanceOwner tells by.
		filepath.Join("..", "..", "ssa", "subst.go"): "3a34e290ee515020946a9fc2a6c65ec03113ebc744f9c20231d78b2b6410fc8b",
	} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != want {
			t.Errorf("%s has changed in x/tools (sha256 %s)", filepath.Join(dir, name), got)
		}
	}
}

// TestTypeparamsInStep fails when the copies in internal/typeparams and
// internal/moreiters are no longer those of the x/tools version in go.mod.
func TestTypeparamsInStep(t *testing.T) {
	testenv.NeedsGoBuild(t)
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "golang.org/x/tools").Output()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(strings.TrimSpace(string(out)), "internal")
	for _, name := range []string{"typeparams/coretype.go", "typeparams/normalize.go", "typeparams/termlist.go",
		"typeparams/typeset.go", "typeparams/typeterm.go", "moreiters/iters.go"} {
		upstream, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		fork, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		// A note that a file is generated precedes the header there; here
		// the header comes first in every file (TestHeaders).
		want := string(upstream)
		if i := strings.Index(want, "// Copyright"); i > 0 {
			want = want[i:]
		}
		if got := strings.ReplaceAll(string(fork), "golang.org/x/vuln/internal/", "golang.org/x/tools/internal/"); got != want {
			t.Errorf("internal/%s is not the copy of %s's; copy it again", name, dir)
		}
	}
}
