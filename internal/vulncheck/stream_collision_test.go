// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"context"
	"errors"
	"fmt"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// factsBuilder makes the facts of a package by hand.
type factsBuilder struct {
	pf   pkgFacts
	strs map[string]int32
}

func newFacts(path string) *factsBuilder {
	return &factsBuilder{pf: pkgFacts{Path: path, Strs: []string{""}}, strs: map[string]int32{"": 0}}
}

func (b *factsBuilder) str(s string) int32 {
	if i, ok := b.strs[s]; ok {
		return i
	}
	i := int32(len(b.pf.Strs))
	b.pf.Strs = append(b.pf.Strs, s)
	b.strs[s] = i
	return i
}

// fn adds a function that calls callee, if one is given.
func (b *factsBuilder) fn(key, pkg, sym string, hash uint64, callee string) *funcFact {
	ff := funcFact{Key: b.str(key), Pkg: b.str(pkg), Sym: b.str(sym), Name: b.str(sym), Sig: b.str("()()"),
		Flags: ffSyntax | ffEntry | ffMember, Hash: hash}
	if callee != "" {
		ff.Calls = []callFact{{Kind: ckStatic, Callee: b.str(callee), Local: -1, Value: -1, Site: -1}}
	}
	b.pf.Funcs = append(b.pf.Funcs, ff)
	return &b.pf.Funcs[len(b.pf.Funcs)-1]
}

func (b *factsBuilder) iface(key string, methods ...string) {
	f := ifaceFact{Key: b.str(key)}
	for _, m := range methods {
		f.Methods = append(f.Methods, methodFact{ID: b.str(m), Sig: b.str("()()")})
	}
	b.pf.Ifaces = append(b.pf.Ifaces, f)
}

func (b *factsBuilder) table(key, method, fn string) {
	b.pf.Tables = append(b.pf.Tables, tableFact{Key: b.str(key),
		Methods: []tableMethod{{Name: b.str(method), ID: b.str(method), Sig: b.str("()()"), Func: b.str(fn)}}})
}

func writeFactFiles(t *testing.T, dir string, pkgs ...*factsBuilder) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "facts"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i, b := range pkgs {
		if _, err := writeGob(filepath.Join(dir, "facts", fmt.Sprintf("%05d.gob", i)), &b.pf); err != nil {
			t.Fatal(err)
		}
	}
}

// TestStreamCollisionsFail checks that the streaming route ends with an
// error, and not with a result, when the facts of two packages disagree
// about what one key stands for, and that it accepts facts that agree.
func TestStreamCollisionsFail(t *testing.T) {
	type pair [2]*factsBuilder
	two := func() pair { return pair{newFacts("example.com/a"), newFacts("example.com/b")} }
	for _, c := range []struct {
		name string
		want string // part of the error, or "" if the facts agree
		make func() pair
	}{
		{"function", `share the key "example.com/a:F"`, func() pair {
			p := two()
			p[0].fn("example.com/a:F", "example.com/a", "F", 1, "")
			p[1].fn("example.com/a:F", "example.com/a", "T.F", 2, "")
			return p
		}},
		{"same function twice", "", func() pair {
			p := two()
			p[0].fn("example.com/a:F", "example.com/a", "F", 1, "")
			p[1].fn("example.com/a:F", "example.com/a", "F", 1, "")
			return p
		}},
		{"interface", `two interfaces with different methods or types share the key "example.com/a:I@7"`, func() pair {
			p := two()
			p[0].iface("example.com/a:I@7", "M")
			p[1].iface("example.com/a:I@7", "N")
			return p
		}},
		{"interface with more methods", "two interfaces with different methods", func() pair {
			p := two()
			p[0].iface("example.com/a:I@7", "M")
			p[1].iface("example.com/a:I@7", "M", "N")
			return p
		}},
		{"same interface twice", "", func() pair {
			p := two()
			p[0].iface("example.com/a:I@7", "M", "N")
			p[1].iface("example.com/a:I@7", "N", "M")
			return p
		}},
		{"method table", `two types with different methods M share the key "example.com/a:T@7"`, func() pair {
			p := two()
			p[0].fn("example.com/a:F", "example.com/a", "F", 1, "")
			p[0].fn("example.com/a:G", "example.com/a", "G", 2, "")
			p[0].table("example.com/a:T@7", "M", "example.com/a:F")
			p[1].table("example.com/a:T@7", "M", "example.com/a:G")
			return p
		}},
		{"same method table twice", "", func() pair {
			p := two()
			p[0].fn("example.com/a:F", "example.com/a", "F", 1, "")
			p[0].table("example.com/a:T@7", "M", "example.com/a:F")
			p[1].table("example.com/a:T@7", "M", "example.com/a:F")
			return p
		}},
		{"node", `two propagation nodes share the key "g:example.com/a:V"`, func() pair {
			p := two()
			f := p[0].fn("example.com/a:F", "example.com/a", "F", 1, "")
			f.Nodes = []nodeFact{{Flags: nfInitType, Key: p[0].str("g:example.com/a:V"), Init: p[0].str("int")}}
			g := p[1].fn("example.com/b:G", "example.com/b", "G", 2, "")
			g.Nodes = []nodeFact{{Flags: nfInitType, Key: p[1].str("g:example.com/a:V"), Init: p[1].str("string")}}
			return p
		}},
		{"same node twice", "", func() pair {
			p := two()
			f := p[0].fn("example.com/a:F", "example.com/a", "F", 1, "")
			f.Nodes = []nodeFact{{Flags: nfInitType, Key: p[0].str("g:example.com/a:V"), Init: p[0].str("int")}}
			g := p[1].fn("example.com/b:G", "example.com/b", "G", 2, "")
			g.Nodes = []nodeFact{{Flags: nfInitType, Key: p[1].str("g:example.com/a:V"), Init: p[1].str("int")}}
			return p
		}},
		{"function without facts", `functions without facts, such as "example.com/b:Missing"`, func() pair {
			p := two()
			p[0].fn("example.com/a:F", "example.com/a", "F", 1, "example.com/b:Missing")
			return p
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			p := c.make()
			writeFactFiles(t, dir, p[0], p[1])
			files, err := filepath.Glob(filepath.Join(dir, "facts", "*.gob"))
			if err != nil || len(files) != 2 {
				t.Fatalf("facts written: %v, %v", files, err)
			}
			// An error here is what a scan ends with.
			_, err = streamSolveFiles(context.Background(), files, func(string, ...any) {})
			if c.want == "" {
				if err != nil {
					t.Fatalf("facts that agree were refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("no error: the scan would have ended with a result")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not tell of %q", err, c.want)
			}
			var ce *keyCollisionError
			if c.name != "function without facts" && !errors.As(err, &ce) {
				t.Errorf("error %q is not a key collision", err)
			}
		})
	}
}

// TestStreamKeyerCollisions checks that the keyer itself refuses to give
// one key to two types, and to key an instance's local type that it has
// not met in the instance.
func TestStreamKeyerCollisions(t *testing.T) {
	pkg := types.NewPackage("example.com/a", "a")
	local := func() *types.Named {
		// As go/ssa makes the copy of a local type for an instance: a
		// type name with a position and no scope.
		return types.NewNamed(types.NewTypeName(token.Pos(7), pkg, "L", nil), types.NewStruct(nil, nil), nil)
	}
	k := newKeyer()
	k.typ(local())
	if k.err == nil || !strings.Contains(k.err.Error(), "outside the instance") {
		t.Errorf("a local type of an unknown instance got a key: %v", k.err)
	}

	// Two declared types that would be written alike.
	scope := types.NewScope(pkg.Scope(), 0, 100, "function")
	declared := func() *types.Named {
		obj := types.NewTypeName(token.Pos(7), pkg, "L", nil)
		n := types.NewNamed(obj, types.NewStruct(nil, nil), nil)
		scope.Insert(obj)
		return n
	}
	k = newKeyer()
	a := declared()
	scope = types.NewScope(pkg.Scope(), 0, 100, "function")
	b := declared()
	if k.typ(a) != k.typ(b) {
		t.Fatal("the test needs two types that are written alike")
	}
	if k.err == nil || !strings.Contains(k.err.Error(), "share the key") {
		t.Errorf("two types under one key were accepted: %v", k.err)
	}
	// Constraint interfaces that differ in what they embed.
	k = newKeyer()
	m := func() *types.Func {
		return types.NewFunc(token.NoPos, pkg, "M", types.NewSignatureType(nil, nil, nil, nil, nil, false))
	}
	term := func(kind types.BasicKind) *types.Term { return types.NewTerm(false, types.Typ[kind]) }
	comparable := types.Universe.Lookup("comparable").Type()
	for _, c := range []struct {
		name string
		a, b *types.Interface
	}{
		{"comparable and a method",
			types.NewInterfaceType([]*types.Func{m()}, []types.Type{comparable}),
			types.NewInterfaceType([]*types.Func{m()}, nil)},
		{"two embedded unions and one",
			types.NewInterfaceType(nil, []types.Type{types.NewUnion([]*types.Term{term(types.Int), term(types.String)}), types.Typ[types.Float64]}),
			types.NewInterfaceType(nil, []types.Type{types.NewUnion([]*types.Term{term(types.Float64), term(types.Int), term(types.String)})})},
	} {
		c.a.Complete()
		c.b.Complete()
		if ka, kb := k.typ(c.a), k.typ(c.b); ka == kb {
			t.Errorf("%s: %s and %s share the key %q", c.name, c.a, c.b, ka)
		}
	}
	if k.err != nil {
		t.Errorf("constraint interfaces: %v", k.err)
	}
	// Types that are identical share a key without complaint.
	k = newKeyer()
	if k.typ(types.NewSlice(types.Typ[types.Int])) != k.typ(types.NewSlice(types.Typ[types.Int])) || k.err != nil {
		t.Errorf("identical types: %v", k.err)
	}
}
