// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"context"
	"errors"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// compareLoad compares the lazy and the streaming route on the packages
// that pattern names in the module at testdata/streamload/dir, with env
// set for the go command. The functions of the packages named sink that
// are called must be the ones in sinks, in both routes, and the routes
// must agree on everything else. It returns the streaming route's run.
func compareLoad(t *testing.T, dir, pattern string, env map[string]string, sinks ...string) *routeRun {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("testdata", "streamload", filepath.FromSlash(dir)))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	lazy := runInMemory(t, dir, []string{pattern}, "lazy")
	stream := runStream(t, dir, []string{pattern})
	called := func(reach map[string]bool) string {
		var out []string
		for k := range reach {
			if pkg, sym, _ := strings.Cut(k, " "); strings.HasSuffix(pkg, "/sink") && sym != "init" {
				out = append(out, sym)
			}
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	sort.Strings(sinks)
	want := strings.Join(sinks, " ")
	if got := called(lazy.reach); got != want {
		t.Errorf("sinks called in the lazy route: %q, want %q", got, want)
	}
	if got := called(stream.reach); got != want {
		t.Errorf("sinks called in the streaming route: %q, want %q", got, want)
	}
	if miss, extra := setDiff(lazy.reach, stream.reach), setDiff(stream.reach, lazy.reach); len(miss)+len(extra) > 0 {
		t.Errorf("called functions: %d in the lazy route are missing from the streaming route, %d are only in the streaming route (lazy %d, streaming %d)",
			len(miss), len(extra), len(lazy.reach), len(stream.reach))
	}
	for _, c := range []struct {
		what string
		a, b *routeFindings
	}{{"dependencies vulnerable", lazy.dep, stream.dep}, {"everything vulnerable", lazy.all, stream.all}} {
		if len(setDiff(c.a.vulns, c.b.vulns))+len(setDiff(c.b.vulns, c.a.vulns))+len(setDiff(c.a.edges, c.b.edges))+len(setDiff(c.b.edges, c.a.edges)) > 0 {
			t.Errorf("%s: the lazy route finds %v, the streaming route %v", c.what, c.a, c.b)
		}
	}
	return stream
}

// TestStreamLoadReplace scans a module that replaces a dependency with a
// directory.
func TestStreamLoadReplace(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	compareLoad(t, "replace/app", "./...", nil, "Direct", "ViaInterface")
}

// TestStreamLoadVendor scans a module with a vendor directory, written by
// go mod vendor. The calls found must be in the vendored files.
func TestStreamLoadVendor(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	stream := compareLoad(t, "vendor/app", "./...", map[string]string{"GOFLAGS": ""}, "Direct", "ViaInterface")
	n := 0
	for v := range stream.dep.vulns {
		if strings.Contains(v, "/sink ") && !strings.Contains(v, " init ") {
			n++
			if !strings.Contains(filepath.ToSlash(v), "/vendor/app/vendor/example.com/lddep/sink/sink.go") {
				t.Errorf("a vulnerable symbol outside the vendor directory: %s", v)
			}
		}
	}
	if n != 2 {
		t.Errorf("%d vulnerable symbols in the vendored package sink, want 2: %v", n, stream.dep.vulns)
	}
}

// TestStreamLoadWorkspace scans a module of a workspace. The workspace
// uses one copy of a dependency and the module's replace directive names
// another, which the go command reads when the workspace is off.
func TestStreamLoadWorkspace(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	t.Run("workspace", func(t *testing.T) {
		compareLoad(t, "work/app", "./...", map[string]string{"GOWORK": "", "GOFLAGS": ""}, "Workspace")
	})
	t.Run("off", func(t *testing.T) {
		compareLoad(t, "work/app", "./...", map[string]string{"GOWORK": "off", "GOFLAGS": ""}, "Replaced")
	})
}

// TestStreamLoadCross scans for other targets than the host: the files
// are those of the target, and so are the sizes of types. A file of the
// module type-checks only where a pointer has four bytes.
func TestStreamLoadCross(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	for _, c := range []struct {
		goos, goarch string
		sinks        []string
	}{
		{"windows", "386", []string{"Windows", "Arch386"}},
		{"windows", "amd64", []string{"Windows", "ArchOther"}},
		{"linux", "386", []string{"Other", "Arch386"}},
		{"linux", "arm64", []string{"Other", "ArchOther"}},
	} {
		t.Run(c.goos+"_"+c.goarch, func(t *testing.T) {
			compareLoad(t, "cross", "./cmd/...", map[string]string{"GOOS": c.goos, "GOARCH": c.goarch, "CGO_ENABLED": "0"}, c.sinks...)
		})
	}
}

// TestStreamLoadSizes checks that the streaming route takes the sizes of
// types from the target of the load.
func TestStreamLoadSizes(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	dir, err := filepath.Abs(filepath.Join("testdata", "streamload", "cross"))
	if err != nil {
		t.Fatal(err)
	}
	for goarch, want := range map[string]int64{"386": 4, "amd64": 8} {
		t.Setenv("GOOS", "linux")
		t.Setenv("GOARCH", goarch)
		t.Setenv("CGO_ENABLED", "0")
		graph := loadForRoute(t, dir, []string{"./cmd/..."}, "stream")
		scan, err := newStreamScan(t.TempDir(), graph)
		if err != nil {
			t.Fatal(err)
		}
		if scan.sizes == nil {
			t.Fatalf("%s: no sizes", goarch)
		}
		if got := scan.sizes.Sizeof(types.Typ[types.Uintptr]); got != want {
			t.Errorf("%s: a uintptr has %d bytes, want %d", goarch, got, want)
		}
	}
}

// TestStreamLoadCgo scans a module one of whose packages has a file for
// builds with cgo and one for builds without, both ways.
func TestStreamLoadCgo(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	t.Run("off", func(t *testing.T) {
		compareLoad(t, "cgooff", "./cmd/...", map[string]string{"CGO_ENABLED": "0"}, "WithoutCgo")
	})
	t.Run("on", func(t *testing.T) {
		t.Setenv("CGO_ENABLED", "1")
		if out, err := exec.Command("go", "list", "-f", "{{.CgoFiles}}", "runtime/cgo").Output(); err != nil || strings.TrimSpace(string(out)) == "[]" {
			t.Skip("cgo is not available")
		}
		compareLoad(t, "cgooff", "./cmd/...", map[string]string{"CGO_ENABLED": "1"}, "WithCgo")
		// A package whose only file uses cgo, imported for its
		// initialization: the go command lists files of its build cache,
		// which have no extension.
		compareLoad(t, "cgo", "./cmd/...", nil, "ViaInit", "ViaInterface")
	})
}

// loadRefused loads the packages that pattern names in the module at dir
// for route, and scans them if that is the streaming route. It returns
// the error of the load or of the scan.
func loadRefused(t *testing.T, dir, pattern, route string) error {
	t.Helper()
	t.Setenv(streamEnv, "")
	t.Setenv(lazyCHAEnv, "")
	if route == "stream" {
		t.Setenv(streamEnv, "1")
		t.Setenv(streamDirEnv, t.TempDir())
	} else {
		t.Setenv(lazyCHAEnv, "1")
	}
	graph := NewPackageGraph(runtime.Version())
	if err := graph.LoadPackagesAndMods(&packages.Config{Dir: dir}, nil, []string{pattern}, true); err != nil {
		return err
	}
	if route != "stream" {
		return nil
	}
	run, err := streamPrepare(context.Background(), graph)
	run.cleanup()
	return err
}

// TestStreamLoadCgoOnlyOff scans, without cgo, a program that imports a
// package whose only file uses cgo. The go command has no files for the
// package then, and both routes must refuse the program.
func TestStreamLoadCgoOnlyOff(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	dir, err := filepath.Abs(filepath.Join("testdata", "streamload", "cgo"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CGO_ENABLED", "0")
	for _, route := range []string{"lazy", "stream"} {
		err := loadRefused(t, dir, "./cmd/...", route)
		if err == nil {
			t.Errorf("the %s route scans a program with a package without files", route)
		} else if !strings.Contains(err.Error(), "build constraints exclude all Go files") {
			t.Errorf("the %s route: %v", route, err)
		}
	}
}

// TestStreamLoadErrors scans programs one of whose packages has an error
// that the go command does not report when it lists the packages. The
// in-memory routes refuse them when they load them, and the streaming
// route must refuse them when it writes the facts, which it does before
// it knows of any vulnerability.
func TestStreamLoadErrors(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	src, err := filepath.Abs(filepath.Join("testdata", "streamload", "syntaxerr"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, file, want string
	}{
		{"type", "package bad\n\nimport \"example.com/syntaxerr/sink\"\n\nfunc Run() { sink.Before() }\n\nfunc Helper() int { sink.After(); return \"\" }\n", "type-checking"},
		{"unused import", "package bad\n\nimport (\n\t\"os\"\n\n\t\"example.com/syntaxerr/sink\"\n)\n\nfunc Run() { sink.Before() }\n", "type-checking"},
		{"undefined", "package bad\n\nimport \"example.com/syntaxerr/sink\"\n\nfunc Run() { sink.Before(); sink.Missing() }\n", "type-checking"},
		{"syntax in a body", "package bad\n\nimport \"example.com/syntaxerr/sink\"\n\nfunc Run() { sink.Before() }\n\nfunc Helper() { sink.After( }\n", "parsing"},
		{"syntax after the imports", "package bad\n\nimport \"example.com/syntaxerr/sink\"\n\nfunc Run() { sink.Before() }\n\n}\n\nfunc Helper() { sink.After() }\n", "parsing"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.CopyFS(dir, os.DirFS(src)); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(dir, "bad"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "bad", "bad.go"), []byte(c.file), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := loadRefused(t, dir, "./cmd/...", "lazy"); err == nil {
				t.Fatal("the lazy route loads the program: the case tests nothing")
			}
			err := loadRefused(t, dir, "./cmd/...", "stream")
			if err == nil {
				t.Fatal("the streaming route scans a program that does not compile")
			}
			if !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "bad.go") {
				t.Errorf("the streaming route's error does not name the %s error or the file: %v", c.want, err)
			}
		})
	}
}

// TestStreamDirShared runs two scans that overlap in one directory that
// holds another file: each must read its own facts, and remove nothing else.
func TestStreamDirShared(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	shared := t.TempDir()
	other := filepath.Join(shared, "facts", "00000.gob")
	if err := os.MkdirAll(filepath.Dir(other), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("not facts"), 0o644); err != nil {
		t.Fatal(err)
	}
	prepare := func(module string) (*streamRun, int) {
		dir, err := filepath.Abs(filepath.Join("testdata", "streamcases", module))
		if err != nil {
			t.Fatal(err)
		}
		graph := loadForRoute(t, dir, []string{"./cmd/..."}, "stream")
		t.Setenv(streamDirEnv, shared)
		run, err := streamPrepare(context.Background(), graph)
		if err != nil {
			t.Fatal(err)
		}
		res, err := streamSolveFiles(context.Background(), run.files, run.log)
		if err != nil {
			t.Fatal(err)
		}
		return run, len(res.reachKeys())
	}
	a, before := prepare("genericcha")
	b, _ := prepare("genericmethods")
	res, err := streamSolveFiles(context.Background(), a.files, a.log)
	if err != nil {
		t.Fatal(err)
	}
	if after := len(res.reachKeys()); after != before || before == 0 {
		t.Errorf("the first scan reaches %d functions, and %d once a second scan wrote its facts", before, after)
	}
	a.cleanup()
	if _, err := os.Stat(b.files[0]); err != nil {
		t.Errorf("the end of one scan removed the facts of another: %v", err)
	}
	b.cleanup()
	entries, err := os.ReadDir(shared)
	if err != nil || len(entries) != 1 || entries[0].Name() != "facts" {
		t.Errorf("left in the directory: %v, %v; want the file that was there alone", entries, err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Error(err)
	}
}

// solved runs the streaming route on a module of testdata.
func solved(t *testing.T, pattern string, dir ...string) *streamResult {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join(append([]string{"testdata"}, dir...)...))
	if err != nil {
		t.Fatal(err)
	}
	res, err := streamSolve(context.Background(), loadForRoute(t, abs, []string{pattern}, "stream"))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// TestStreamLateRuntimeType checks that the streaming route finds a call on
// a type that is converted to an interface only in a method of a generic
// type. The in-memory routes miss it.
func TestStreamLateRuntimeType(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	if got := solved(t, "./...", "streamcomplete").reachKeys(); !got["example.com/streamcomplete/sink Next"] {
		t.Errorf("sink.Next is called, and is not among the functions reached: %v", got)
	}
}

// TestStreamConstraintTypes checks that class hierarchy analysis heeds the
// types that a constraint names: no type but *T implements the constraint
// of a.Start, and so *a.Engine does not.
func TestStreamConstraintTypes(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	res := solved(t, "./cmd/...", "streamcases", "coretypes")
	in1 := res.s.slice(nil)
	calls := 0
	for f := range res.s.funcs {
		if b := &res.s.funcs[f]; in1[f] {
			for _, c := range res.s.calls[b.callOff : b.callOff+b.nCalls] {
				if _, ok := res.s.ifaceTypes[c.callee]; ok && c.kind == ckInvoke {
					calls++
				}
			}
		}
	}
	if calls == 0 {
		t.Error("the first slice has no call through a constraint that names types, which this test is about")
	}
	if in := res.keys(func(f int32) bool { return in1[f] }); in["example.com/coretypes/a Engine.Start"] {
		t.Error("the first slice has a.Engine's method: its constraint was taken for an interface without types")
	}
}

// TestStreamRefusesTests checks that a scan of test packages is refused
// before anything is scanned.
func TestStreamRefusesTests(t *testing.T) {
	t.Setenv(streamEnv, "1")
	graph := NewPackageGraph(runtime.Version())
	err := graph.LoadPackagesAndMods(&packages.Config{Dir: filepath.Join("testdata", "streamcomplete"), Tests: true}, nil, []string{"./..."}, true)
	if err == nil || !strings.Contains(err.Error(), "does not support -test") {
		t.Errorf("got %v, want an error that names -test", err)
	}
}

// TestStreamNewerGoCommand checks that a go command newer than govulncheck's
// own Go version is refused with the explanation go/packages gives, which
// package scan looks for.
func TestStreamNewerGoCommand(t *testing.T) {
	graph := loadForRoute(t, filepath.Join("testdata", "streamcases", "coretypes"), []string{"./..."}, "stream")
	if graph.goMinor == 0 {
		t.Fatal("the version of the go command is not known")
	}
	graph.goMinor = 999
	_, err := streamSolve(context.Background(), graph)
	var le *streamLoadError
	if !errors.As(err, &le) || !strings.Contains(err.Error(), "This application uses version go") || !strings.Contains(err.Error(), "It may fail to process source files") {
		t.Errorf("got %v, want go/packages' explanation", err)
	}
}

// A cancelAfter is a context that is cancelled once Err has been asked n
// times.
type cancelAfter struct {
	context.Context
	n int
}

func (c *cancelAfter) Err() error {
	if c.n--; c.n < 0 {
		return context.Canceled
	}
	return nil
}

// TestStreamCancel cancels a scan at every point that heeds it: each must
// end the scan with the context's error, and leave no facts.
func TestStreamCancel(t *testing.T) {
	if testing.Short() {
		t.Skip("scans a module many times")
	}
	graph := loadForRoute(t, filepath.Join("testdata", "streamcomplete"), []string{"./..."}, "stream")
	dir := t.TempDir()
	t.Setenv(streamDirEnv, dir)
	affected := everySymbolVulnerable(graph, true)
	scan := func(ctx context.Context) error {
		run, err := streamPrepare(ctx, graph)
		defer run.cleanup()
		if err == nil {
			_, _, err = run.calledVulnSymbols(ctx, graph, affected)
		}
		return err
	}
	all := &cancelAfter{context.Background(), 1 << 30}
	if err := scan(all); err != nil {
		t.Fatal(err)
	}
	points := 1<<30 - all.n
	packages := len(graph.DepPkgs()) + len(graph.TopPkgs())
	if points <= 2*packages {
		t.Fatalf("%d points for %d packages: none after the facts are read", points, packages)
	}
	// The ends of the range, where every kind of point is: the packages are
	// all alike.
	for n := 0; n < points; n++ {
		if n == 2 {
			n = 2*packages - 2
		}
		if err := scan(&cancelAfter{context.Background(), n}); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled at point %d of %d: got %v", n, points, err)
		}
		if n > 2*packages+20 {
			break
		}
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) > 0 {
		t.Errorf("left after the scans: %v, %v", left, err)
	}
}

// TestStreamKeep checks that the facts stay when they are asked for.
func TestStreamKeep(t *testing.T) {
	graph := loadForRoute(t, filepath.Join("testdata", "streamcomplete"), []string{"./..."}, "stream")
	dir := t.TempDir()
	t.Setenv(streamDirEnv, dir)
	t.Setenv(streamKeepEnv, "1")
	if _, err := streamSolve(context.Background(), graph); err != nil {
		t.Fatal(err)
	}
	if kept, _ := filepath.Glob(filepath.Join(dir, "govulncheck-stream-*", "facts", "*.gob")); len(kept) == 0 {
		t.Error("no facts kept")
	}
}
