// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"context"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"runtime"
	"sort"
	"time"

	"golang.org/x/tools/go/packages"

	"golang.org/x/vuln/internal/osv"
)

// streamEnv selects the streaming route of the symbol scan (UniDoc fork).
//
// The other routes hold the syntax, types and SSA of the whole program in
// memory at once. This route handles one package at a time and keeps on
// disk, per function, what callGraph reads from the SSA: the type flows
// vta derives from its instructions, its call sites and the functions it
// refers to. The call graph is then computed from those facts alone, with
// the steps of callGraph: a forward slice with class hierarchy analysis
// and two rounds of VTA. See stream_load.go, stream_facts.go and
// stream_solve.go.
const streamEnv = "GOVULNCHECK_STREAM"

// streamDirEnv names the directory in which each scan makes one of its own
// for its facts; by default the one for temporary files. A scan removes its
// own directory when it ends, unless streamKeepEnv is set to 1; one that is
// killed leaves it. With streamLogEnv set to 1, a scan reports its steps on
// standard error.
const (
	streamDirEnv  = "GOVULNCHECK_STREAM_DIR"
	streamKeepEnv = "GOVULNCHECK_STREAM_KEEP"
	streamLogEnv  = "GOVULNCHECK_STREAM_LOG"
)

// useStream reports whether the streaming route is selected.
func useStream() bool { return os.Getenv(streamEnv) == "1" }

func streamLog() func(string, ...any) {
	if os.Getenv(streamLogEnv) != "1" {
		return func(string, ...any) {}
	}
	start := time.Now()
	return func(format string, args ...any) {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		fmt.Fprintf(os.Stderr, "stream [%6.1fs heap %4dMB] %s\n", time.Since(start).Seconds(), ms.HeapAlloc>>20, fmt.Sprintf(format, args...))
	}
}

// streamRun is a streaming scan whose facts are written.
type streamRun struct {
	files   []string
	log     func(string, ...any)
	cleanup func() // removes the facts
}

// streamPrepare is the load of the syntax and types and buildSSA for the
// streaming route: it parses, type-checks and builds every package of
// graph, and writes the facts. graph must have been loaded without syntax
// or types. An error is what the in-memory routes report when they load
// the packages: a file that does not parse or a package that does not
// type-check. The caller must call cleanup of the result, which is never
// nil.
func streamPrepare(ctx context.Context, graph *PackageGraph) (*streamRun, error) {
	run := &streamRun{log: streamLog()}
	var err error
	run.files, run.cleanup, err = streamWrite(ctx, graph, run.log)
	return run, err
}

// calledVulnSymbols is callGraph and calledVulnSymbols for the streaming
// route.
func (run *streamRun) calledVulnSymbols(ctx context.Context, graph *PackageGraph, affVulns affectingVulns) ([]*FuncNode, []*Vuln, error) {
	res, err := streamSolveFiles(ctx, run.files, run.log)
	if err != nil {
		return nil, nil, err
	}
	entries, vulns, err := res.vulnCallGraph(ctx, graph, affVulns)
	run.log("done: %d called symbols", len(vulns))
	return entries, vulns, err
}

// streamWrite writes the facts of graph's packages to a new directory in
// the one streamDirEnv names, or in the default one for temporary files.
// cleanup removes the new directory, and nothing else: the directory named
// may hold other files, and the facts of other scans, also of ones that run
// at the same time.
func streamWrite(ctx context.Context, graph *PackageGraph, log func(string, ...any)) (files []string, cleanup func(), err error) {
	cleanup = func() {}
	parent := os.Getenv(streamDirEnv)
	if parent != "" {
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return nil, cleanup, err
		}
	}
	dir, err := os.MkdirTemp(parent, "govulncheck-stream-")
	if err != nil {
		return nil, cleanup, err
	}
	if os.Getenv(streamKeepEnv) != "1" {
		cleanup = func() { os.RemoveAll(dir) }
	}
	if files, err = streamFacts(ctx, dir, graph, log); err != nil {
		return nil, cleanup, err
	}
	return files, cleanup, nil
}

// streamSolveFiles computes the call graph from the facts in files.
func streamSolveFiles(ctx context.Context, files []string, log func(string, ...any)) (*streamResult, error) {
	runtime.GC()

	s := newSolver()
	s.log = log
	for _, name := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := s.load(name); err != nil {
			return nil, err
		}
	}
	s.finish()
	log("loaded: %d functions, %d nodes, %d call sites, %d types with methods, %d entry points, %d functions without facts",
		len(s.funcs), len(s.nodeFlags), len(s.calls), len(s.tables), len(s.entries), len(s.undefined))
	if n := len(s.undefined); n > 0 {
		// A function some body calls or refers to has no facts, so its
		// own calls would be missed.
		return nil, fmt.Errorf("streaming scan: %d functions without facts, such as %q", n, s.undefinedKey())
	}
	return s.solve(ctx)
}

// streamFacts writes the facts of graph's packages to dir.
func streamFacts(ctx context.Context, dir string, graph *PackageGraph, log func(string, ...any)) ([]string, error) {
	scan, err := newStreamScan(dir, graph)
	if err != nil {
		return nil, err
	}
	scan.log = log
	if os.Getenv(streamLogEnv) == "1" {
		scan.heap = func() uint64 {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			return ms.HeapAlloc
		}
	}
	if err := scan.run(ctx, graph.TopPkgs()); err != nil {
		return nil, err
	}
	st := scan.stats
	log("facts: %d packages (%d pinned), %d functions (%d duplicates skipped), %d MB facts, %d MB export data, %d builds repeated",
		st.Packages, st.Pinned, st.Funcs, st.SkippedFuncs, st.FactBytes>>20, st.ExportBytes>>20, st.Retries)
	log("largest heap in use after a build: %d MB, at %s", st.MaxHeap>>20, st.MaxHeapPkg)
	log("time: check %v, build %v (emit %v), write %v, export %v", st.Check.Round(time.Millisecond), st.Build.Round(time.Millisecond), st.Emit.Round(time.Millisecond), st.Write.Round(time.Millisecond), st.Export.Round(time.Millisecond))
	return scan.files, nil
}

type revEdge struct{ caller, call int32 }

// vulnCallGraph is calledVulnSymbols and vulnCallGraph: the vulnerable
// symbols a reachable function calls, each with the graph of the calls
// that lead to it from the entry points, without the functions that have
// no syntax.
func (r *streamResult) vulnCallGraph(ctx context.Context, graph *PackageGraph, affVulns affectingVulns) ([]*FuncNode, []*Vuln, error) {
	s := r.s
	sinks := make(map[int32][]*osv.Entry)
	vulnsOf := func(f int32) []*osv.Entry {
		sf := &s.funcs[f]
		if !sf.defined || !s.kept(f) {
			return nil
		}
		p := s.pkgs[sf.pkg]
		return affVulns.ForSymbol(pkgModPath(graph.GetPackage(p)), p, sf.sym)
	}
	for f := range s.funcs {
		if r.via[f] {
			if vs := vulnsOf(int32(f)); len(vs) > 0 {
				sinks[int32(f)] = vs
			}
		}
	}
	if len(sinks) == 0 {
		return nil, nil, nil
	}

	// Calls between kept functions, by callee. A call through functions
	// without syntax counts as a call of what they call, at the first site.
	rev := make(map[int32][]revEdge)
	var seen map[int32]bool
	var expand func(caller, ci, g int32)
	expand = func(caller, ci, g int32) {
		if seen[g] {
			return
		}
		seen[g] = true
		if s.kept(g) {
			rev[g] = append(rev[g], revEdge{caller, ci})
			return
		}
		b := &s.funcs[g]
		for cj := b.callOff; cj < b.callOff+b.nCalls; cj++ {
			for _, h := range s.callees(cj, r.final) {
				expand(caller, ci, h)
			}
		}
	}
	for f := range s.funcs {
		if !r.reach[f] || !s.kept(int32(f)) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		b := &s.funcs[f]
		for ci := b.callOff; ci < b.callOff+b.nCalls; ci++ {
			gs := s.callees(ci, r.final)
			if len(gs) == 1 && s.kept(gs[0]) { // most calls
				rev[gs[0]] = append(rev[gs[0]], revEdge{int32(f), ci})
				continue
			}
			seen = make(map[int32]bool)
			for _, g := range gs {
				expand(int32(f), ci, g)
			}
		}
	}

	// The functions that reach a sink, and what to read about them.
	inGraph := make(map[int32]bool)
	var stack []int32
	for f := range sinks {
		inGraph[f] = true
		stack = append(stack, f)
	}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, e := range rev[f] {
			if !inGraph[e.caller] {
				inGraph[e.caller] = true
				stack = append(stack, e.caller)
			}
		}
	}
	// calledVulnSymbols also reports a vulnerable entry point that nothing
	// calls, when it leads to a vulnerable symbol that is called: it is
	// in the graph then, as a caller.
	for _, e := range s.entries {
		if _, ok := sinks[e]; !ok && inGraph[e] {
			if vs := vulnsOf(e); len(vs) > 0 {
				sinks[e] = vs
			}
		}
	}
	type want struct {
		node  *FuncNode
		sites map[int32][]*CallSite // by call ordinal
	}
	byFile := make(map[int32]map[int32]*want) // file -> function index
	need := func(f int32) *want {
		b := &s.funcs[f]
		m := byFile[b.file]
		if m == nil {
			m = make(map[int32]*want)
			byFile[b.file] = m
		}
		w := m[b.idx]
		if w == nil {
			w = &want{sites: make(map[int32][]*CallSite)}
			m[b.idx] = w
		}
		return w
	}
	nodes := make(map[int32]*FuncNode)
	for f := range inGraph {
		n := &FuncNode{}
		nodes[f] = n
		need(f).node = n
	}
	for f := range inGraph {
		for _, e := range rev[f] {
			cs := &CallSite{Parent: nodes[e.caller]}
			nodes[f].CallSites = append(nodes[f].CallSites, cs)
			w := need(e.caller)
			ord := e.call - s.funcs[e.caller].callOff
			w.sites[ord] = append(w.sites[ord], cs)
		}
	}
	for file, m := range byFile {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		pf, err := readFacts(s.fileStrs[file])
		if err != nil {
			return nil, nil, err
		}
		for idx, w := range m {
			ff := &pf.Funcs[idx]
			if n := w.node; n != nil {
				n.Name = pf.Strs[ff.Name]
				n.RecvType = pf.Strs[ff.Recv]
				n.Package = graph.GetPackage(pf.Strs[ff.Pkg])
				n.Pos = &token.Position{Filename: pf.Strs[ff.File], Offset: int(ff.Off), Line: int(ff.Line), Column: int(ff.Col)}
			}
			for ord, sites := range w.sites {
				c := &ff.Calls[ord]
				for _, cs := range sites {
					cs.Name = pf.Strs[c.Name]
					cs.RecvType = pf.Strs[c.RecvT]
					cs.Resolved = c.Flags&cfResolved != 0
					cs.Pos = &token.Position{Filename: pf.Strs[c.File], Offset: int(c.Off), Line: int(c.Line), Column: int(c.Col)}
				}
			}
		}
	}
	for _, n := range nodes {
		if isInit(n) {
			parseImports(n.Package)
		}
	}

	var entries []*FuncNode
	var entryIDs []int32
	for _, e := range s.entries {
		if inGraph[e] {
			entryIDs = append(entryIDs, e)
		}
	}
	sort.Slice(entryIDs, func(i, j int) bool { return entryIDs[i] < entryIDs[j] })
	for i, e := range entryIDs {
		if i == 0 || entryIDs[i-1] != e {
			entries = append(entries, nodes[e])
		}
	}
	var vulns []*Vuln
	for f, osvs := range sinks {
		for _, o := range osvs {
			vulns = append(vulns, calledVuln(nodes[f], o, s.funcs[f].sym, nodes[f].Package))
		}
	}
	return entries, vulns, nil
}

// parseImports gives pkg the syntax of its files up to their imports, which
// the streaming route's load does not provide. The witness code takes the
// positions of initializers and of the calls between them from it.
func parseImports(pkg *packages.Package) {
	if len(pkg.Syntax) > 0 {
		return
	}
	pkg.Fset = token.NewFileSet()
	// All files, as in streamScan.process, which also covers those cgo
	// wrote. An error cannot be new: process has parsed every file in full
	// before, and refused the program on any error.
	for _, name := range pkg.CompiledGoFiles {
		if f, _ := parser.ParseFile(pkg.Fset, name, nil, parser.ImportsOnly); f != nil {
			pkg.Syntax = append(pkg.Syntax, f)
		}
	}
}
