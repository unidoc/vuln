// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"fmt"
	"go/ast"
	"go/types"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// keyer gives types and functions names that are the same in every
// per-package program of a streaming scan (see stream.go). Identical types
// get the same key, and different types and functions get different keys:
// the facts of a scan are joined by key, so what two things under one key
// have would be taken for one thing's.
//
// A key is built from package paths, identifiers, numbers and quoted
// strings, held apart by characters that none of them can contain:
//
//	path:Name                 a package-level type or function (no import
//	                          path holds a colon, no identifier a dot)
//	path:Name[A,B]            an instance, with its type arguments
//	path:Recv.Name            a method
//	path:Name@pos             a type declared in a function
//	path:Name@pos<fn>         the same type in the instance fn of a generic
//	                          function: each instance has its own
//	$Name@pos                 a type parameter
//	fn$1                      the first function literal of fn
//	wrapper(T)id, instwrap(fn)
//	bound(T)id#fn#1, thunk(T)id#fn#1
//	                          the first method value or method expression of
//	                          fn: SSA makes a function for each, and what
//	                          flows into one does not flow into another
//
// and the forms of writeType for the composite types.
type keyer struct {
	types map[types.Type]string
	funcs map[*ssa.Function]string
	byKey map[string]types.Type // the first type that got each key
	err   error                 // the first collision

	// The instance each local type of an instance belongs to, and the
	// instance whose body is being emitted.
	owner map[*types.TypeName]string
	ctx   *ssa.Function

	// The use each bound method closure and thunk was made for.
	uses map[*ssa.Function]string
}

func newKeyer() *keyer {
	return &keyer{types: make(map[types.Type]string), funcs: make(map[*ssa.Function]string),
		byKey: make(map[string]types.Type), owner: make(map[*types.TypeName]string), uses: make(map[*ssa.Function]string)}
}

// in tells the keyer that the body of f is being emitted, and returns a
// function that ends that.
func (k *keyer) in(f *ssa.Function) func() {
	for f.Parent() != nil {
		f = f.Parent()
	}
	prev := k.ctx
	k.ctx = f
	return func() { k.ctx = prev }
}

// instanceOwner returns the key of the instance of a generic function
// that the type named obj is local to, or "" if obj is not such a type.
//
// SSA gives each instance its own copy of the types the generic function
// declares (see subster.named in go/ssa). The copy has the name and the
// position of the declared type and nothing that tells the instance, so
// the keyer has to learn it where the type first shows: in the body of the
// instance, or of a function literal in it. Elsewhere the type can only be
// part of a type or a type argument that the instance's body made first.
func (k *keyer) instanceOwner(obj *types.TypeName) string {
	pkg := obj.Pkg()
	if pkg == nil || obj.Parent() != nil || !obj.Pos().IsValid() {
		// A declared type, whose scope is its parent, or one of the
		// types SSA has for its own values, which have no position.
		return ""
	}
	if s, ok := k.owner[obj]; ok {
		return s
	}
	f := k.ctx
	var origin *ssa.Function
	if f != nil && len(f.TypeArgs()) > 0 {
		origin = f.Origin()
	}
	if origin == nil || origin.Syntax() == nil || obj.Pos() < origin.Syntax().Pos() || obj.Pos() >= origin.Syntax().End() {
		k.fail("local type %s.%s of an instance of a generic function was met outside the instance (in %v)", pkg.Path(), obj.Name(), f)
		k.owner[obj] = "?"
		return "?"
	}
	k.owner[obj] = "" // not expected to be asked for while the instance's key is made
	s := k.fn(f)
	k.owner[obj] = s
	k.own(obj.Type().Underlying(), origin.Syntax(), s, make(map[types.Type]bool))
	return s
}

// learn gives the local types that the body of f names f for their owner, if
// f is an instance of a generic function or a function literal in one. Not
// every type of a body gets a key while the body is emitted.
func (k *keyer) learn(f *ssa.Function) {
	root := k.ctx
	if root == nil || len(root.TypeArgs()) == 0 || root.Origin() == nil || root.Origin().Syntax() == nil {
		return
	}
	s, syntax, seen := k.fn(root), root.Origin().Syntax(), make(map[types.Type]bool)
	var buf [10]*ssa.Value
	for _, b := range f.Blocks {
		for _, instr := range b.Instrs {
			if v, ok := instr.(ssa.Value); ok {
				k.own(v.Type(), syntax, s, seen)
			}
			for _, op := range instr.Operands(buf[:0]) {
				if *op != nil {
					k.own((*op).Type(), syntax, s, seen)
				}
			}
		}
	}
}

// orphan reports whether t names a local type of an instance that has no
// owner yet, and if adopt is set gives each such type an owner of its own.
// SSA also builds instances that no emitted function calls, such as those a
// blank function calls. Nothing flows into their types, but they are types
// of the running program for SSA, and so their methods are callees of class
// hierarchy analysis.
func (k *keyer) orphan(t types.Type, adopt string) bool {
	found := false
	walkType(t, make(map[types.Type]bool), func(obj *types.TypeName) bool {
		if obj.Pkg() == nil || obj.Parent() != nil || !obj.Pos().IsValid() {
			return false
		}
		if _, ok := k.owner[obj]; ok {
			return false
		}
		found = true
		if adopt != "" {
			k.owner[obj] = "?" + adopt + "#" + strconv.Itoa(len(k.owner))
		}
		return true
	})
	return found
}

// own gives the local types that t names, and that are declared in syntax,
// the owner s. t is part of a local type of the instance s of the generic
// function whose syntax it is. Such a type can become a type of the running
// program through that one alone, and then be met outside the instance's
// body. One that has an owner keeps it: it came in with the type arguments,
// whose keys are made before.
func (k *keyer) own(t types.Type, syntax ast.Node, s string, seen map[types.Type]bool) {
	walkType(t, seen, func(obj *types.TypeName) bool {
		if obj.Pkg() == nil || obj.Parent() != nil || obj.Pos() < syntax.Pos() || obj.Pos() >= syntax.End() {
			return false
		}
		if _, ok := k.owner[obj]; ok {
			return false
		}
		k.owner[obj] = s
		return true
	})
}

// walkType calls named for each named type that t is made of, and goes on
// into its underlying type if named returns true.
func walkType(t types.Type, seen map[types.Type]bool, named func(*types.TypeName) bool) {
	t = types.Unalias(t)
	if t == nil || seen[t] {
		return
	}
	seen[t] = true
	walk := func(t types.Type) { walkType(t, seen, named) }
	switch t := t.(type) {
	case *types.Named:
		for i := 0; i < t.TypeArgs().Len(); i++ {
			walk(t.TypeArgs().At(i))
		}
		if named(t.Obj()) {
			walk(t.Underlying())
		}
	case *types.Pointer:
		walk(t.Elem())
	case *types.Slice:
		walk(t.Elem())
	case *types.Array:
		walk(t.Elem())
	case *types.Chan:
		walk(t.Elem())
	case *types.Map:
		walk(t.Key())
		walk(t.Elem())
	case *types.Struct:
		for i := 0; i < t.NumFields(); i++ {
			walk(t.Field(i).Type())
		}
	case *types.Tuple:
		for i := 0; i < t.Len(); i++ {
			walk(t.At(i).Type())
		}
	case *types.Signature:
		walk(t.Params())
		walk(t.Results())
	case *types.Interface:
		for i := 0; i < t.NumExplicitMethods(); i++ {
			walk(t.ExplicitMethod(i).Signature())
		}
		for i := 0; i < t.NumEmbeddeds(); i++ {
			walk(t.EmbeddedType(i))
		}
	case *types.Union:
		for i := 0; i < t.Len(); i++ {
			walk(t.Term(i).Type())
		}
	}
}

// A keyCollisionError tells that two different things got one key, or
// that facts under one key disagree. The facts of a scan are joined by
// key, so the scan cannot go on: what it knows of one of the two would
// be lost, and with it calls.
type keyCollisionError struct{ msg string }

func (e *keyCollisionError) Error() string { return "streaming scan: " + e.msg }

func collisionf(format string, args ...any) error {
	return &keyCollisionError{fmt.Sprintf(format, args...)}
}

func (k *keyer) fail(format string, args ...any) {
	if k.err == nil {
		k.err = collisionf(format, args...)
	}
}

func (k *keyer) typ(t types.Type) string {
	if s, ok := k.types[t]; ok {
		return s
	}
	var b strings.Builder
	k.writeType(&b, t)
	s := b.String()
	k.types[t] = s
	if prev, ok := k.byKey[s]; !ok {
		k.byKey[s] = t
	} else if !types.Identical(prev, t) {
		k.fail("types %s and %s share the key %q", prev, t, s)
	}
	return s
}

func (k *keyer) writeType(b *strings.Builder, t types.Type) {
	switch t := types.Unalias(t).(type) {
	case nil:
		b.WriteString("<nil>")
	case *types.Basic:
		switch t.Kind() {
		case types.Uint8:
			b.WriteString("uint8")
		case types.Int32:
			b.WriteString("int32")
		default:
			b.WriteString(t.Name())
		}
	case *types.Named:
		obj := t.Obj()
		if pkg := obj.Pkg(); pkg != nil {
			b.WriteString(pkg.Path())
			b.WriteByte(':')
			b.WriteString(obj.Name())
			if obj.Parent() != pkg.Scope() {
				// A type declared in a function, by where: one FileSet
				// holds the files of the whole scan, each parsed once.
				b.WriteByte('@')
				b.WriteString(strconv.Itoa(int(obj.Pos())))
				if owner := k.instanceOwner(obj); owner != "" {
					b.WriteByte('<')
					b.WriteString(owner)
					b.WriteByte('>')
				}
			}
		} else {
			b.WriteString(obj.Name())
		}
		if targs := t.TypeArgs(); targs.Len() > 0 {
			b.WriteByte('[')
			for i := 0; i < targs.Len(); i++ {
				if i > 0 {
					b.WriteByte(',')
				}
				b.WriteString(k.typ(targs.At(i)))
			}
			b.WriteByte(']')
		}
	case *types.TypeParam:
		b.WriteByte('$')
		b.WriteString(t.Obj().Name())
		b.WriteByte('@')
		b.WriteString(strconv.Itoa(int(t.Obj().Pos())))
	case *types.Pointer:
		b.WriteByte('*')
		b.WriteString(k.typ(t.Elem()))
	case *types.Slice:
		b.WriteString("[]")
		b.WriteString(k.typ(t.Elem()))
	case *types.Array:
		fmt.Fprintf(b, "[%d]", t.Len())
		b.WriteString(k.typ(t.Elem()))
	case *types.Map:
		b.WriteString("map[")
		b.WriteString(k.typ(t.Key()))
		b.WriteByte(']')
		b.WriteString(k.typ(t.Elem()))
	case *types.Chan:
		switch t.Dir() {
		case types.SendOnly:
			b.WriteString("chan<- ")
		case types.RecvOnly:
			b.WriteString("<-chan ")
		default:
			b.WriteString("chan ")
		}
		b.WriteByte('(')
		b.WriteString(k.typ(t.Elem()))
		b.WriteByte(')')
	case *types.Signature:
		b.WriteString("func")
		k.writeSig(b, t)
	case *types.Tuple:
		k.writeTuple(b, t, false)
	case *types.Struct:
		b.WriteString("struct{")
		for i := 0; i < t.NumFields(); i++ {
			f := t.Field(i)
			if f.Embedded() {
				b.WriteByte('!')
			}
			if !f.Exported() && f.Pkg() != nil {
				b.WriteString(f.Pkg().Path())
				b.WriteByte(':')
			}
			b.WriteString(f.Name())
			b.WriteByte(' ')
			b.WriteString(k.typ(f.Type()))
			if tag := t.Tag(i); tag != "" {
				b.WriteString(strconv.Quote(tag))
			}
			b.WriteByte(';')
		}
		b.WriteByte('}')
	case *types.Interface:
		b.WriteString("interface{")
		ms := make([]string, 0, t.NumMethods())
		for i := 0; i < t.NumMethods(); i++ {
			m := t.Method(i)
			ms = append(ms, m.Id()+k.sig(m.Signature()))
		}
		sort.Strings(ms)
		for _, m := range ms {
			b.WriteString(m)
			b.WriteByte(';')
		}
		var terms []string
		k.ifaceTerms(t, &terms, make(map[*types.Interface]bool))
		// The embedded type terms restrict the type set one after the
		// other; the terms of a union widen it.
		if len(terms) > 0 {
			sort.Strings(terms)
			b.WriteByte('&')
			b.WriteString(strings.Join(terms, "&"))
		}
		if t.IsComparable() {
			b.WriteString("&comparable")
		}
		b.WriteByte('}')
	case *types.Union:
		for i := 0; i < t.Len(); i++ {
			if i > 0 {
				b.WriteByte('|')
			}
			if t.Term(i).Tilde() {
				b.WriteByte('~')
			}
			b.WriteString(k.typ(t.Term(i).Type()))
		}
	default:
		b.WriteString(t.String())
	}
}

// ifaceTerms collects the type terms that restrict t's type set.
func (k *keyer) ifaceTerms(t *types.Interface, out *[]string, seen map[*types.Interface]bool) {
	if seen[t] {
		return
	}
	seen[t] = true
	for i := 0; i < t.NumEmbeddeds(); i++ {
		e := types.Unalias(t.EmbeddedType(i))
		switch u := e.Underlying().(type) {
		case *types.Interface:
			k.ifaceTerms(u, out, seen)
		default:
			*out = append(*out, k.typ(e))
		}
	}
}

func (k *keyer) sig(s *types.Signature) string {
	var b strings.Builder
	k.writeSig(&b, s)
	return b.String()
}

func (k *keyer) writeSig(b *strings.Builder, s *types.Signature) {
	if tp := s.TypeParams(); tp.Len() > 0 {
		fmt.Fprintf(b, "[%d]", tp.Len())
	}
	k.writeTuple(b, s.Params(), s.Variadic())
	k.writeTuple(b, s.Results(), false)
}

func (k *keyer) writeTuple(b *strings.Builder, t *types.Tuple, variadic bool) {
	b.WriteByte('(')
	for i := 0; i < t.Len(); i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		if variadic && i == t.Len()-1 {
			b.WriteString("...")
		}
		b.WriteString(k.typ(t.At(i).Type()))
	}
	b.WriteByte(')')
}

// Kinds of function, by where a streaming scan finds its body.
const (
	fkDeclared = iota // declared in a package: its package holds the body
	fkCarried         // wrapper, bound, thunk or instance: every program that makes one holds its body
)

func funcKind(f *ssa.Function) int {
	for f.Parent() != nil {
		f = f.Parent()
	}
	s := f.Synthetic
	if strings.HasPrefix(s, "wrapper") || strings.HasPrefix(s, "bound") || strings.HasPrefix(s, "thunk") ||
		strings.HasPrefix(s, "instance of") || strings.HasPrefix(s, "instantiation wrapper") {
		return fkCarried
	}
	return fkDeclared
}

// fn returns the key of f.
func (k *keyer) fn(f *ssa.Function) string {
	if s, ok := k.funcs[f]; ok {
		return s
	}
	s := k.fnKey(f)
	k.funcs[f] = s
	return s
}

func (k *keyer) fnKey(f *ssa.Function) string {
	if p := f.Parent(); p != nil {
		for i, a := range p.AnonFuncs {
			if a == f {
				return k.fn(p) + "$" + strconv.Itoa(i+1)
			}
		}
		return k.fn(p) + "$!" + f.Name()
	}
	syn := f.Synthetic
	var recv types.Type
	if r := f.Signature.Recv(); r != nil {
		recv = r.Type()
	}
	switch {
	case strings.HasPrefix(syn, "wrapper"):
		return "wrapper(" + k.typ(recv) + ")" + k.objName(f)
	case strings.HasPrefix(syn, "bound"):
		var t types.Type
		if len(f.FreeVars) == 1 {
			t = f.FreeVars[0].Type()
		}
		return "bound(" + k.typ(t) + ")" + k.objName(f) + k.use(f)
	case strings.HasPrefix(syn, "thunk"):
		var t types.Type
		if f.Signature.Params().Len() > 0 {
			t = f.Signature.Params().At(0).Type()
		}
		return "thunk(" + k.typ(t) + ")" + k.objName(f) + k.use(f)
	case strings.HasPrefix(syn, "instantiation wrapper"):
		return "instwrap(" + k.declKey(f) + ")"
	}
	return k.declKey(f)
}

// number tells the bound method closures and thunks that the body of f
// uses apart. It must be called before any of them gets its key.
func (k *keyer) number(f *ssa.Function) {
	n := 0
	var buf [10]*ssa.Value
	for _, b := range f.Blocks {
		for _, instr := range b.Instrs {
			for _, op := range instr.Operands(buf[:0]) {
				g, ok := (*op).(*ssa.Function)
				if !ok || !strings.HasPrefix(g.Synthetic, "bound") && !strings.HasPrefix(g.Synthetic, "thunk") {
					continue
				}
				if _, ok := k.uses[g]; !ok {
					n++
					k.uses[g] = "#" + k.fn(f) + "#" + strconv.Itoa(n)
				}
			}
		}
	}
}

// use is the part of f's key that tells which use f was made for.
func (k *keyer) use(f *ssa.Function) string {
	s, ok := k.uses[f]
	if !ok {
		k.fail("%s was met outside the function that uses it", f)
	}
	return s
}

// objName is the name of the method a synthetic function stands for,
// qualified when it is not exported.
func (k *keyer) objName(f *ssa.Function) string {
	if obj, ok := f.Object().(*types.Func); ok && obj != nil {
		return obj.Id()
	}
	return f.Name()
}

// declKey is the key of a declared function, a package initializer or
// an instance of a generic function.
func (k *keyer) declKey(f *ssa.Function) string {
	var b strings.Builder
	g := f
	if o := f.Origin(); o != nil {
		g = o
	}
	pkg := ""
	if obj := g.Object(); obj != nil && obj.Pkg() != nil {
		pkg = obj.Pkg().Path()
	} else if g.Pkg != nil {
		pkg = g.Pkg.Pkg.Path()
	}
	// The colon ends the path: with a dot, a function F of a package
	// p.T and a method F of a type T of a package p would be one.
	b.WriteString(pkg)
	b.WriteByte(':')
	if r := g.Signature.Recv(); r != nil {
		t := types.Unalias(r.Type())
		if p, ok := t.(*types.Pointer); ok {
			t = types.Unalias(p.Elem())
		}
		if n, ok := t.(*types.Named); ok {
			b.WriteString(n.Obj().Name())
		} else {
			b.WriteByte('(')
			b.WriteString(k.typ(t))
			b.WriteByte(')')
		}
		b.WriteByte('.')
	}
	name, _, _ := strings.Cut(g.Name(), "[")
	b.WriteString(name)
	if targs := f.TypeArgs(); len(targs) > 0 {
		b.WriteByte('[')
		for i, t := range targs {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(k.typ(t))
		}
		b.WriteByte(']')
	}
	return b.String()
}
