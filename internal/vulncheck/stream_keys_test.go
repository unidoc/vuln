// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"go/types"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// TestStreamKeysInjective builds the modules of testdata/streamcases as
// whole programs, where every function and type exists once, and checks
// that the keyer gives different functions and different types different
// keys: the functions that ssautil.AllFunctions lists and the types of
// their values. Among the modules are a package and a type that spell
// alike (a.v2 and a.v2), local types of several instances of one generic
// function, and net/http with what it imports.
func TestStreamKeysInjective(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	dirs, err := filepath.Glob(filepath.Join("testdata", "streamcases", "*"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no modules: %v", err)
	}
	for _, dir := range dirs {
		dir, _ := filepath.Abs(dir)
		t.Run(filepath.Base(dir), func(t *testing.T) {
			graph := loadForRoute(t, dir, []string{"./..."}, "lazy")
			prog, _ := buildSSA(graph.TopPkgs(), graph.TopPkgs()[0].Fset)
			var fns []*ssa.Function
			for f := range ssautil.AllFunctions(prog) {
				fns = append(fns, f)
			}
			// Parents first, as the emitter meets them: an instance's
			// local types are learnt in its body.
			sort.Slice(fns, func(i, j int) bool { return fns[i].String() < fns[j].String() })
			k := newKeyer()
			byKey := make(map[string]*ssa.Function)
			nTypes := 0
			var visit func(f *ssa.Function)
			seen := make(map[*ssa.Function]bool)
			visit = func(f *ssa.Function) {
				if seen[f] {
					return
				}
				seen[f] = true
				if p := f.Parent(); p != nil {
					visit(p)
				}
				done := k.in(f)
				defer done()
				k.learn(f)
				k.number(f)
				key := k.fn(f)
				if g, ok := byKey[key]; ok && !sameSynthetic(f, g) {
					t.Errorf("functions %s (%s) and %s (%s) share the key %q", g, g.Synthetic, f, f.Synthetic, key)
				}
				byKey[key] = f
				for _, p := range f.Params {
					k.typ(p.Type())
				}
				for _, v := range f.FreeVars {
					k.typ(v.Type())
				}
				var buf [10]*ssa.Value
				for _, b := range f.Blocks {
					for _, instr := range b.Instrs {
						if v, ok := instr.(ssa.Value); ok {
							k.typ(v.Type())
							nTypes++
						}
						for _, op := range instr.Operands(buf[:0]) {
							if *op != nil {
								k.typ((*op).Type())
							}
						}
					}
				}
				for _, a := range f.AnonFuncs {
					visit(a)
				}
			}
			// Declared functions first, and from each the functions it
			// refers to; then the rest, the wrappers of method sets. An
			// instance's local types are learnt in the instance that
			// declares them, and show elsewhere only as type arguments
			// and in the types and wrappers made from them.
			var order func(f *ssa.Function)
			ordered := make(map[*ssa.Function]bool)
			order = func(f *ssa.Function) {
				if ordered[f] {
					return
				}
				ordered[f] = true
				visit(f)
				var buf [10]*ssa.Value
				var walk func(g *ssa.Function)
				walk = func(g *ssa.Function) {
					for _, b := range g.Blocks {
						for _, instr := range b.Instrs {
							for _, op := range instr.Operands(buf[:0]) {
								if h, ok := (*op).(*ssa.Function); ok && h.Parent() == nil {
									order(h)
								}
							}
						}
					}
					for _, a := range g.AnonFuncs {
						walk(a)
					}
				}
				walk(f)
			}
			for _, f := range fns {
				if f.Parent() == nil && (f.Synthetic == "" || f.Synthetic == "package initializer") {
					order(f)
				}
			}
			// The methods of types last: a local type of an instance that
			// no listed function refers to gets an owner here, as the
			// emitter gives it one.
			for _, f := range fns {
				if f.Parent() == nil && f.Signature.Recv() == nil {
					order(f)
				}
			}
			for _, f := range fns {
				if f.Parent() == nil {
					if r := f.Signature.Recv(); r != nil {
						k.orphan(r.Type(), "test")
					}
					order(f)
				}
			}
			if k.err != nil {
				t.Error(k.err)
			}
			t.Logf("%d functions, %d keys of functions, %d keys of types", len(fns), len(byKey), len(k.byKey))
			if len(byKey) == 0 || len(k.byKey) == 0 {
				t.Error("nothing was checked")
			}
		})
	}
}

// sameSynthetic reports whether f and g are two copies SSA made of one
// synthetic function, such as the wrappers of one method of two identical
// struct types. Bound method closures and thunks are made for one use each,
// and are not the same.
func sameSynthetic(f, g *ssa.Function) bool {
	if f == g {
		return true
	}
	if strings.HasPrefix(f.Synthetic, "bound") || strings.HasPrefix(f.Synthetic, "thunk") {
		return false
	}
	if f.Synthetic == "" || f.Synthetic != g.Synthetic || f.String() != g.String() || len(f.FreeVars) != len(g.FreeVars) {
		return false
	}
	if !types.Identical(f.Signature, g.Signature) {
		return false
	}
	fr, gr := f.Signature.Recv(), g.Signature.Recv()
	if (fr == nil) != (gr == nil) || fr != nil && !types.Identical(fr.Type(), gr.Type()) {
		return false
	}
	for i := range f.FreeVars {
		if !types.Identical(f.FreeVars[i].Type(), g.FreeVars[i].Type()) {
			return false
		}
	}
	return true
}
