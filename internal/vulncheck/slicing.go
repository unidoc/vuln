// Copyright 2021 The Go Authors. All rights reserved.
// Copyright 2026 UniDoc ehf. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/ssa"
)

// forwardSlice computes the transitive closure of functions forward reachable
// via calls in cg or referred to in an instruction starting from `sources`.
func forwardSlice(sources map[*ssa.Function]bool, cg *callgraph.Graph) map[*ssa.Function]bool {
	seen := make(map[*ssa.Function]bool)
	var visit func(f *ssa.Function)
	visit = func(f *ssa.Function) {
		if seen[f] {
			return
		}
		seen[f] = true

		if n := cg.Nodes[f]; n != nil {
			for _, e := range n.Out {
				if e.Site != nil {
					visit(e.Callee.Func)
				}
			}
		}

		var buf [10]*ssa.Value // avoid alloc in common case
		for _, b := range f.Blocks {
			for _, instr := range b.Instrs {
				for _, op := range instr.Operands(buf[:0]) {
					if fn, ok := (*op).(*ssa.Function); ok {
						visit(fn)
					}
				}
			}
		}
	}
	for source := range sources {
		visit(source)
	}
	return seen
}

// lazyForwardSlice computes a forward slice from sources without building a
// call graph: the callees of a dynamic call site come from callees, and a
// static call site's callee and every function an instruction refers to are
// followed directly.
//
// Unlike forwardSlice on the CHA call graph (cha.CallGraph), it resolves the
// call sites of every function it reaches. The CHA graph has edges only out of
// the functions in ssautil.AllFunctions, and the slice can reach functions
// outside that list: an exported method of an unexported type that is never
// converted to an interface is an entry point of a library package, but the
// list leaves it out, and so are the functions it alone refers to. Resolving
// their call sites too makes the slice a superset of forwardSlice's.
func lazyForwardSlice(sources map[*ssa.Function]bool, callees func(ssa.CallInstruction) []*ssa.Function) map[*ssa.Function]bool {
	seen := make(map[*ssa.Function]bool)
	var visit func(f *ssa.Function)
	visit = func(f *ssa.Function) {
		if seen[f] {
			return
		}
		seen[f] = true

		var buf [10]*ssa.Value // avoid alloc in common case
		for _, b := range f.Blocks {
			for _, instr := range b.Instrs {
				if site, ok := instr.(ssa.CallInstruction); ok {
					if g := site.Common().StaticCallee(); g != nil {
						visit(g)
					} else {
						for _, g := range callees(site) {
							visit(g)
						}
					}
				}
				for _, op := range instr.Operands(buf[:0]) {
					if fn, ok := (*op).(*ssa.Function); ok {
						visit(fn)
					}
				}
			}
		}
	}
	for source := range sources {
		visit(source)
	}
	return seen
}
