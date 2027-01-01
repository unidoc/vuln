// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"context"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/vuln/internal"
	"golang.org/x/vuln/internal/osv"
)

// A routeRun is what one route of the symbol scan found in a program.
type routeRun struct {
	reach map[string]bool // "package symbol" of the functions a reachable function calls

	// The result of the scan when every symbol of the dependencies is
	// vulnerable (dep), and when those of the top packages are too (all).
	dep, all *routeFindings
}

// routeFindings is a Result in a form two routes can be compared by.
type routeFindings struct {
	vulns   map[string]bool // "osv package symbol @position"
	entries map[string]bool // the entry points in the traces
	edges   map[string]bool // "callee <- caller, call site": the traces
}

func (f *routeFindings) String() string {
	return fmt.Sprintf("%d vulnerable symbols, %d entry points, %d calls", len(f.vulns), len(f.entries), len(f.edges))
}

func loadForRoute(t *testing.T, dir string, patterns []string, route string) *PackageGraph {
	t.Helper()
	t.Setenv(streamEnv, "")
	t.Setenv(lazyCHAEnv, "")
	switch route {
	case "lazy":
		t.Setenv(lazyCHAEnv, "1")
	case "stream":
		t.Setenv(streamEnv, "1")
		t.Setenv(streamDirEnv, t.TempDir())
	}
	graph := NewPackageGraph(runtime.Version())
	if err := graph.LoadPackagesAndMods(&packages.Config{Dir: dir}, nil, patterns, true); err != nil {
		t.Fatalf("load: %v", err)
	}
	return graph
}

// everySymbolVulnerable returns vulnerabilities that affect every symbol
// of the packages of graph: of all of them, or of all but the top ones.
func everySymbolVulnerable(graph *PackageGraph, top bool) affectingVulns {
	isTop := make(map[string]bool)
	for _, p := range graph.TopPkgs() {
		isTop[p.PkgPath] = true
	}
	byMod := make(map[string][]string)
	seen := make(map[*packages.Package]bool)
	var visit func(p *packages.Package)
	visit = func(p *packages.Package) {
		if seen[p] {
			return
		}
		seen[p] = true
		for _, q := range p.Imports {
			visit(q)
		}
		if isTop[p.PkgPath] && !top {
			return
		}
		mod := pkgModPath(p)
		if IsStdPackage(p.PkgPath) {
			mod = internal.GoStdModulePath
		}
		byMod[mod] = append(byMod[mod], p.PkgPath)
	}
	for _, p := range graph.TopPkgs() {
		visit(p)
	}
	var aff affectingVulns
	for mod, paths := range byMod {
		sort.Strings(paths)
		a := osv.Affected{Module: osv.Module{Path: mod}}
		for _, p := range paths {
			a.EcosystemSpecific.Packages = append(a.EcosystemSpecific.Packages, osv.Package{Path: p})
		}
		aff = append(aff, &ModVulns{
			Module: &packages.Module{Path: mod},
			Vulns:  []*osv.Entry{{ID: "TEST-" + mod, Affected: []osv.Affected{a}}},
		})
	}
	sort.Slice(aff, func(i, j int) bool { return aff[i].Module.Path < aff[j].Module.Path })
	return aff
}

func findingsOf(entries []*FuncNode, vulns []*Vuln) *routeFindings {
	f := &routeFindings{vulns: make(map[string]bool), entries: make(map[string]bool), edges: make(map[string]bool)}
	pos := func(p interface{ String() string }) string { return p.String() }
	node := func(n *FuncNode) string {
		pkg := ""
		if n.Package != nil {
			pkg = n.Package.PkgPath
		}
		// Without the name: an instance is named after its type arguments
		// as the program that made it wrote them. The position tells it.
		recv := n.RecvType
		if recv != "" {
			recv = "(method)"
		}
		return pkg + " " + recv + " @" + pos(n.Pos)
	}
	seen := make(map[*FuncNode]bool)
	var visit func(n *FuncNode)
	visit = func(n *FuncNode) {
		if seen[n] {
			return
		}
		seen[n] = true
		for _, cs := range n.CallSites {
			name, _, _ := strings.Cut(cs.Name, "[") // without the type arguments, as for node
			f.edges[fmt.Sprintf("%s <- %s, call of %q on %q, static %v @%s", node(n), node(cs.Parent), name, cs.RecvType, cs.Resolved, pos(cs.Pos))] = true
			visit(cs.Parent)
		}
	}
	for _, v := range vulns {
		pkg := ""
		if v.Package != nil {
			pkg = v.Package.PkgPath
		}
		f.vulns[fmt.Sprintf("%s %s %s @%s", v.OSV.ID, pkg, v.Symbol, pos(v.CallSink.Pos))] = true
		visit(v.CallSink)
	}
	// The entry points that a trace can start at. The in-memory routes
	// also list entry points that only unreachable functions call, which
	// no trace leads to.
	for _, e := range entries {
		if seen[e] {
			f.entries[node(e)] = true
		}
	}
	return f
}

// runInMemory runs the upstream or the lazy route on the packages that
// patterns name in the module at dir.
func runInMemory(t *testing.T, dir string, patterns []string, route string) *routeRun {
	t.Helper()
	graph := loadForRoute(t, dir, patterns, route)
	if len(graph.TopPkgs()) == 0 {
		t.Fatal("no packages")
	}
	prog, ssaPkgs := buildSSA(graph.TopPkgs(), graph.TopPkgs()[0].Fset)
	entries := entryPoints(ssaPkgs)
	cg, err := callGraph(context.Background(), prog, entries)
	if err != nil {
		t.Fatal(err)
	}
	run := &routeRun{reach: reachKeys(cg, entries)}
	run.dep = findingsOf(calledVulnSymbols(entries, everySymbolVulnerable(graph, false), cg, graph))
	run.all = findingsOf(calledVulnSymbols(entries, everySymbolVulnerable(graph, true), cg, graph))
	return run
}

// runStream runs the streaming route.
func runStream(t *testing.T, dir string, patterns []string) *routeRun {
	t.Helper()
	graph := loadForRoute(t, dir, patterns, "stream")
	prepared, err := streamPrepare(context.Background(), graph)
	defer prepared.cleanup()
	if err != nil {
		t.Fatalf("streaming route: %v", err)
	}
	res, err := streamSolveFiles(context.Background(), prepared.files, prepared.log)
	if err != nil {
		t.Fatalf("streaming route: %v", err)
	}
	run := &routeRun{reach: res.reachKeys()}
	for _, top := range []bool{false, true} {
		entries, vulns, err := res.vulnCallGraph(context.Background(), graph, everySymbolVulnerable(graph, top))
		if err != nil {
			t.Fatalf("streaming route: %v", err)
		}
		if top {
			run.all = findingsOf(entries, vulns)
		} else {
			run.dep = findingsOf(entries, vulns)
		}
	}
	return run
}

func setDiff(a, b map[string]bool) []string {
	var out []string
	for k := range a {
		if !b[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// compareRoutes reports what the route named in has and the streaming
// route lacks as errors, and the converse as errors if exact is set.
func compareRoutes(t *testing.T, name string, in, stream *routeRun, exact bool) {
	t.Helper()
	check := func(what string, a, b map[string]bool) {
		t.Helper()
		miss := setDiff(a, b)
		for i, k := range miss {
			if i == 20 {
				t.Errorf("... and %d more", len(miss)-i)
				break
			}
			t.Errorf("%s: in the %s route, missing from the streaming route: %s", what, name, k)
		}
		extra := setDiff(b, a)
		if !exact {
			if len(extra) > 0 {
				t.Logf("%s: %d only in the streaming route (not in the %s route), such as %s", what, len(extra), name, extra[0])
			}
			return
		}
		for i, k := range extra {
			if i == 20 {
				t.Errorf("... and %d more", len(extra)-i)
				break
			}
			t.Errorf("%s: only in the streaming route (not in the %s route): %s", what, name, k)
		}
	}
	check("called function", in.reach, stream.reach)
	for _, c := range []struct {
		what string
		a, b *routeFindings
	}{{"dependencies vulnerable", in.dep, stream.dep}, {"everything vulnerable", in.all, stream.all}} {
		check(c.what+": vulnerable symbol", c.a.vulns, c.b.vulns)
		check(c.what+": entry point", c.a.entries, c.b.entries)
		check(c.what+": call in a trace", c.a.edges, c.b.edges)
	}
}

// mainPackages returns the paths of the main packages among those the
// patterns name in the module at dir, and whether there are others.
func mainPackages(t *testing.T, dir string, patterns []string) (mains []string, others bool) {
	t.Helper()
	pkgs, err := packages.Load(&packages.Config{Dir: dir, Mode: packages.NeedName}, patterns...)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pkgs {
		if p.Name == "main" {
			mains = append(mains, p.PkgPath)
		} else {
			others = true
		}
	}
	sort.Strings(mains)
	return mains, others
}

// funcKey is "package symbol" of f, as vulnerable symbols are matched.
func funcKey(f *ssa.Function) string { return pkgPath(f) + " " + dbFuncName(f) }

// reachKeys returns the keys of the functions of cg that have an incoming
// edge from a function reachable from entries, which is what
// calledVulnSymbols reports a vulnerable symbol on.
func reachKeys(cg *callgraph.Graph, entries []*ssa.Function) map[string]bool {
	seen := make(map[*callgraph.Node]bool)
	keys := make(map[string]bool)
	var stack []*callgraph.Node
	for _, e := range entries {
		if n := cg.Nodes[e]; n != nil && !seen[n] {
			seen[n] = true
			stack = append(stack, n)
		}
	}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, e := range n.Out {
			keys[funcKey(e.Callee.Func)] = true
			if !seen[e.Callee] {
				seen[e.Callee] = true
				stack = append(stack, e.Callee)
			}
		}
	}
	return keys
}

// reachKeys is reachKeys for the streaming route.
func (r *streamResult) reachKeys() map[string]bool {
	return r.keys(func(f int32) bool { return r.via[f] && r.s.kept(f) })
}

// keys returns the keys of the functions for which pick holds.
func (r *streamResult) keys(pick func(f int32) bool) map[string]bool {
	keys := make(map[string]bool)
	for f := range r.s.funcs {
		sf := &r.s.funcs[f]
		if sf.defined && pick(int32(f)) {
			keys[r.s.pkgs[sf.pkg]+" "+sf.sym] = true
		}
	}
	return keys
}

// streamSolve computes the call graph of graph with the streaming route.
func streamSolve(ctx context.Context, graph *PackageGraph) (*streamResult, error) {
	run, err := streamPrepare(ctx, graph)
	defer run.cleanup()
	if err != nil {
		return nil, err
	}
	return streamSolveFiles(ctx, run.files, run.log)
}
