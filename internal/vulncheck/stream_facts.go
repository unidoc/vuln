// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	bin "encoding/binary"
	"go/ast"
	"go/token"
	"go/types"
	"hash/fnv"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/vuln/internal/typeparams"
	"golang.org/x/vuln/internal/vtaflow"
)

// The facts of one package, as a streaming scan stores them on disk: for
// each function with a body its type flows and call sites, and the method
// tables of the types that can reach an interface. Strings are indices
// into Strs.

type pkgFacts struct {
	Path     string
	Strs     []string
	Entries  []int32 // keys of entry points whose bodies other packages hold
	Funcs    []funcFact
	Ifaces   []ifaceFact
	Tables   []tableFact
	Generics []genericFact
}

const (
	nfInFlow = 1 << iota
	nfRef
	nfInitType // Init is a type key
	nfInitFunc // Init is a function key
)

type nodeFact struct {
	Flags uint8
	Key   int32 // 0 for a node only this function body has
	Init  int32
}

const (
	ffSyntax = 1 << iota
	ffPkgInit
	ffEntry
	ffRecv
	ffObject
	ffParam0Func
	ffBody
	ffMember // a member of its package: ssautil.AllFunctions starts from these
)

type funcFact struct {
	Key, Pkg, Sym, Name, Recv int32
	File                      int32
	Line, Col, Off            int32
	Flags                     uint16
	Sig                       int32 // signature key, without the receiver
	Hash                      uint64
	Nodes                     []nodeFact
	Params, Results           []int32 // node indices
	Edges                     []int32 // pairs of node indices
	Calls                     []callFact
	Refs                      []int32 // keys of the functions the body refers to
}

const (
	ckStatic = iota + 1
	ckInvoke
	ckDynamic
)

const (
	cfValue = 1 << iota
	cfResolved
)

type callFact struct {
	Kind, Flags   uint8
	Callee        int32 // ckStatic: function key
	Iface         int32 // ckInvoke: index into Ifaces
	Method, MName int32 // ckInvoke: method id and name
	Sig           int32 // ckDynamic: signature key
	Local         int32 // node the callees are looked up on, or -1
	Value         int32 // node of the called value, or -1
	Args          []int32
	Site          int32 // node of the result, or -1
	Tuple         []int32
	Name, RecvT   int32
	File          int32
	Line, Col     int32
	Off           int32
}

type methodFact struct{ ID, Sig int32 }

type ifaceFact struct {
	Key     int32
	Methods []methodFact

	// The constraint of a type parameter can name the types that
	// implement it. If Closed is set, no other types than Types do.
	Closed bool
	Types  []int32
}

type tableMethod struct{ Name, ID, Sig, Func int32 }

// A tableFact is the method set of a type. Listed tells that
// ssautil.AllFunctions would list the type's methods, which makes them
// callees of class hierarchy analysis: the type is exported, or a runtime
// type of the program. A fact with Listed and no methods marks a type
// whose table another package holds.
type tableFact struct {
	Key     int32
	Listed  bool
	Methods []tableMethod
}

// A genericFact is the method set of the receiver of a method as a generic
// type declares it, such as *Box[T]. It is no type of the running program,
// but generic code calls the method, and class hierarchy analysis takes
// any function of the program with a receiver for a callee. Each method has
// type parameters of its own, and so a receiver type of its own. Type
// propagation does not use these: it asks for the methods of a type with
// Program.MethodValue, which has none for a type with type parameters.
type genericFact struct {
	Key     int32
	ID      int32 // of the method
	Func    int32
	Methods []methodFact
}

// emitter turns the functions of one per-package SSA program into facts.
type emitter struct {
	prog  *ssa.Program
	pkg   *ssa.Package
	keys  *keyer
	vb    vtaflow.Builder
	facts *pkgFacts
	strs  map[string]int32
	top   bool // pkg is one of the scan's top packages

	entries map[*ssa.Function]bool
	members map[*ssa.Function]bool
	seen    map[*ssa.Function]bool
	work    []*ssa.Function
	tables  map[string]int // index in facts.Tables + 1, or -1 for a type without a fact
	ifaces  map[string]int32
	emitted map[string]uint64 // hash of the function emitted under each key

	missingBodies map[*types.Package]bool // packages of generic functions that have no syntax here
}

func newEmitter(prog *ssa.Program, pkg *ssa.Package, top bool) *emitter {
	e := &emitter{prog: prog, pkg: pkg, keys: newKeyer(), top: top,
		facts:   &pkgFacts{Path: pkg.Pkg.Path(), Strs: []string{""}},
		strs:    map[string]int32{"": 0},
		entries: make(map[*ssa.Function]bool), members: make(map[*ssa.Function]bool), seen: make(map[*ssa.Function]bool),
		tables: make(map[string]int), ifaces: make(map[string]int32), emitted: make(map[string]uint64)}
	return e
}

func (e *emitter) str(s string) int32 {
	if i, ok := e.strs[s]; ok {
		return i
	}
	i := int32(len(e.facts.Strs))
	e.facts.Strs = append(e.facts.Strs, s)
	e.strs[s] = i
	return i
}

// here reports whether this program holds f's body: f is declared in the
// package, or is a function every program makes for itself.
func (e *emitter) here(f *ssa.Function) bool {
	if funcKind(f) == fkCarried {
		return true
	}
	for f.Parent() != nil {
		f = f.Parent()
	}
	return f.Pkg == e.pkg
}

func (e *emitter) add(f *ssa.Function) {
	if f == nil || e.seen[f] {
		return
	}
	e.seen[f] = true
	if e.here(f) {
		e.work = append(e.work, f)
	}
	if r := f.Signature.Recv(); r != nil && f.Object() != nil {
		e.table(r.Type(), false)
		if f.Signature.RecvTypeParams().Len() > 0 && len(f.TypeArgs()) == 0 {
			e.generic(f)
		}
	}
}

// generic emits the method set of the receiver of f, a method of a generic
// type as declared.
func (e *emitter) generic(f *ssa.Function) {
	t := f.Signature.Recv().Type()
	g := genericFact{Key: e.str(e.keys.typ(t)), ID: e.str(f.Object().(*types.Func).Id()), Func: e.str(e.keys.fn(f))}
	mset := e.prog.MethodSets.MethodSet(t)
	for i := 0; i < mset.Len(); i++ {
		sel := mset.At(i)
		// No interface has a method with type parameters.
		if sig, ok := sel.Type().(*types.Signature); ok && sig.TypeParams().Len() == 0 {
			g.Methods = append(g.Methods, methodFact{ID: e.str(sel.Obj().Id()), Sig: e.str(e.keys.sig(sig))})
		}
	}
	e.facts.Generics = append(e.facts.Generics, g)
}

// run emits the package.
func (e *emitter) run() *pkgFacts {
	if e.top {
		for _, f := range entryPoints([]*ssa.Package{e.pkg}) {
			e.entries[f] = true
			if !e.here(f) {
				e.facts.Entries = append(e.facts.Entries, e.str(e.keys.fn(f)))
			}
		}
	}
	for _, mem := range e.pkg.Members {
		switch mem := mem.(type) {
		case *ssa.Function:
			e.members[mem] = true
			e.add(mem)
		case *ssa.Type:
			named, ok := mem.Type().(*types.Named)
			if !ok || types.IsInterface(named) {
				continue
			}
			if named.TypeParams() == nil {
				listed := ast.IsExported(mem.Name())
				e.table(named, listed)
				e.table(types.NewPointer(named), listed)
			}
			// The methods of a generic type and generic methods, as
			// declared: generic code calls them, and only this package
			// has their bodies.
			for i := 0; i < named.NumMethods(); i++ {
				if m := named.Method(i); named.TypeParams() != nil || m.Signature().TypeParams() != nil {
					e.add(e.prog.FuncValue(m))
				}
			}
		}
	}
	done := make(map[types.Type]bool)
	for {
		for len(e.work) > 0 {
			f := e.work[len(e.work)-1]
			e.work = e.work[:len(e.work)-1]
			e.function(f)
		}
		// Types that became runtime types since the last look. Those with
		// local types of an instance whose body was not met wait: a method
		// of another type may lead to it.
		var orphans []types.Type
		for _, t := range e.prog.RuntimeTypes() {
			switch {
			case done[t]:
			case e.keys.orphan(t, ""):
				orphans = append(orphans, t)
			default:
				done[t] = true
				e.table(t, true)
			}
		}
		if len(e.work) > 0 {
			continue
		}
		if len(orphans) == 0 {
			break
		}
		for _, t := range orphans {
			done[t] = true
			e.keys.orphan(t, e.pkg.Pkg.Path())
			e.table(t, true)
		}
	}
	return e.facts
}

// declaredElsewhere reports whether t is a package-level, non-generic
// named type of another package, or a pointer to one: that package emits
// its method table.
func (e *emitter) declaredElsewhere(t types.Type) bool {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	n, ok := t.(*types.Named)
	if !ok {
		return false
	}
	obj := n.Obj()
	return obj.Pkg() != nil && obj.Pkg() != e.pkg.Pkg && obj.Parent() == obj.Pkg().Scope() &&
		n.TypeArgs().Len() == 0 && n.TypeParams().Len() == 0
}

// table emits the method table of t, once, and marks it listed if asked.
func (e *emitter) table(t types.Type, listed bool) {
	if t == nil || types.IsInterface(t) {
		return
	}
	if _, ok := types.Unalias(t).(*types.TypeParam); ok {
		return
	}
	key := e.keys.typ(t)
	if i, ok := e.tables[key]; ok {
		if !listed {
			return
		}
		switch {
		case i > 0:
			e.facts.Tables[i-1].Listed = true
		case e.prog.MethodSets.MethodSet(t).Len() > 0:
			e.facts.Tables = append(e.facts.Tables, tableFact{Key: e.str(key), Listed: true})
			e.tables[key] = len(e.facts.Tables)
		}
		return
	}
	e.tables[key] = -1
	mset := e.prog.MethodSets.MethodSet(t)
	if mset.Len() == 0 {
		return
	}
	tf := tableFact{Key: e.str(key), Listed: listed}
	if !e.declaredElsewhere(t) {
		for i := 0; i < mset.Len(); i++ {
			sel := mset.At(i)
			f := e.prog.MethodValue(sel)
			if f == nil {
				continue
			}
			e.add(f)
			sig, _ := sel.Type().(*types.Signature)
			if sig == nil {
				continue
			}
			tf.Methods = append(tf.Methods, tableMethod{
				Name: e.str(f.Name()),
				ID:   e.str(sel.Obj().Id()),
				Sig:  e.str(e.keys.sig(sig)),
				Func: e.str(e.keys.fn(f)),
			})
		}
	}
	if len(tf.Methods) > 0 || listed {
		e.facts.Tables = append(e.facts.Tables, tf)
		e.tables[key] = len(e.facts.Tables)
	}
}

func (e *emitter) iface(t types.Type) int32 {
	key := e.keys.typ(t)
	if i, ok := e.ifaces[key]; ok {
		return i
	}
	it := t.Underlying().(*types.Interface)
	f := ifaceFact{Key: e.str(key)}
	for i := 0; i < it.NumMethods(); i++ {
		m := it.Method(i)
		f.Methods = append(f.Methods, methodFact{ID: e.str(m.Id()), Sig: e.str(e.keys.sig(m.Signature()))})
	}
	f.Closed, f.Types = e.terms(it)
	i := int32(len(e.facts.Ifaces))
	e.facts.Ifaces = append(e.facts.Ifaces, f)
	e.ifaces[key] = i
	return i
}

// terms returns the types whose union it is restricted to, such as *T for
// interface{ *T; M() }, and whether it has such a restriction. A term ~U
// admits types by their underlying type, which the facts do not have, and
// so it counts as none: class hierarchy analysis then offers more callees
// than it has to, as it does for a comparable constraint.
func (e *emitter) terms(it *types.Interface) (closed bool, ts []int32) {
	if it.IsMethodSet() {
		return false, nil
	}
	set := typeparams.TypeSetOf(it)
	if set.Unrestricted() {
		return false, nil
	}
	for i := 0; i < set.Len(); i++ {
		t := set.Term(i)
		if t.Tilde() {
			return false, nil
		}
		ts = append(ts, e.str(e.keys.typ(t.Type())))
	}
	return true, ts
}

// funcNodes numbers the nodes one function body uses.
type funcNodes struct {
	e     *emitter
	f     *ssa.Function
	idx   map[vtaflow.Node]int32
	nodes []nodeFact
}

func (fn *funcNodes) node(n vtaflow.Node) int32 {
	if i, ok := fn.idx[n]; ok {
		return i
	}
	e := fn.e
	info := vtaflow.Describe(n)
	var nf nodeFact
	key := ""
	tk := func() string { return e.keys.typ(info.Type) }
	switch info.Kind {
	case vtaflow.KConstant:
		key = "c:" + tk()
	case vtaflow.KPointer:
		key = "p:" + tk()
	case vtaflow.KMapKey:
		key = "mk:" + tk()
	case vtaflow.KMapValue:
		key = "mv:" + tk()
	case vtaflow.KSliceElem:
		key = "se:" + tk()
	case vtaflow.KChannelElem:
		key = "ce:" + tk()
	case vtaflow.KField:
		key = "f:" + tk() + "#" + strconv.Itoa(info.Index)
	case vtaflow.KGlobal:
		g := info.Global
		p := ""
		if g.Pkg != nil {
			p = g.Pkg.Pkg.Path()
		}
		key = "g:" + p + ":" + g.Name()
	case vtaflow.KFunction:
		key = "fn:" + e.keys.fn(info.Func)
	case vtaflow.KResultVar:
		key = "r:" + e.keys.fn(info.Func) + "#" + strconv.Itoa(info.Index)
	case vtaflow.KNestedPtrInterface:
		key = "npi:" + tk()
	case vtaflow.KNestedPtrFunction:
		key = "npf:" + tk()
	case vtaflow.KPanicArg:
		key = "panic"
	case vtaflow.KRecoverReturn:
		key = "recover"
	case vtaflow.KLocal, vtaflow.KIndexedLocal:
		// Parameters and free variables are named by their function, since
		// other functions' flows reach them. Other values belong to the
		// body being emitted.
		switch v := info.Val.(type) {
		case *ssa.Parameter:
			key = "l:" + e.keys.fn(v.Parent()) + "#p" + strconv.Itoa(paramIndex(v))
		case *ssa.FreeVar:
			key = "l:" + e.keys.fn(v.Parent()) + "#f" + strconv.Itoa(freeVarIndex(v))
		default:
			if instr, ok := info.Val.(ssa.Instruction); ok && instr.Parent() != fn.f {
				// Not expected: a register of another function.
				key = "l:" + e.keys.fn(instr.Parent()) + "#v" + info.Val.Name()
			}
		}
		if info.Kind == vtaflow.KIndexedLocal && key != "" {
			key += "[" + strconv.Itoa(info.Index) + "]"
		}
	}
	nf.Key = e.str(key)
	if vtaflow.HasInFlow(n) {
		nf.Flags |= nfInFlow
	}
	if vtaflow.IsReference(n) {
		nf.Flags |= nfRef
	}
	if t, f, ok := vtaflow.InitialType(n); ok {
		if f != nil {
			nf.Flags |= nfInitFunc
			nf.Init = e.str(e.keys.fn(f))
			e.add(f)
		} else {
			nf.Flags |= nfInitType
			nf.Init = e.str(e.keys.typ(t))
			e.table(t, false)
		}
	}
	i := int32(len(fn.nodes))
	fn.nodes = append(fn.nodes, nf)
	fn.idx[n] = i
	return i
}

func paramIndex(p *ssa.Parameter) int {
	for i, q := range p.Parent().Params {
		if q == p {
			return i
		}
	}
	return -1
}

func freeVarIndex(v *ssa.FreeVar) int {
	for i, q := range v.Parent().FreeVars {
		if q == v {
			return i
		}
	}
	return -1
}

func (e *emitter) pos(p token.Pos) (file int32, line, col, off int32) {
	if !p.IsValid() {
		return 0, 0, 0, 0
	}
	pp := e.prog.Fset.Position(p)
	return e.str(pp.Filename), int32(pp.Line), int32(pp.Column), int32(pp.Offset)
}

// function emits f.
func (e *emitter) function(f *ssa.Function) {
	if f.Blocks == nil && strings.HasPrefix(f.Synthetic, "instance of") {
		if o := f.Origin(); o != nil && o.Syntax() == nil && o.Object() != nil && o.Object().Pkg() != nil {
			if e.missingBodies == nil {
				e.missingBodies = make(map[*types.Package]bool)
			}
			e.missingBodies[o.Object().Pkg()] = true
		}
	}
	defer e.keys.in(f)()
	e.keys.learn(f)
	e.keys.number(f)
	ff := funcFact{
		Key:  e.str(e.keys.fn(f)),
		Pkg:  e.str(pkgPath(f)),
		Sym:  e.str(dbFuncName(f)),
		Name: e.str(f.Name()),
		Recv: e.str(funcRecvType(f)),
	}
	ff.File, ff.Line, ff.Col, ff.Off = e.pos(f.Pos())
	if f.Syntax() != nil {
		ff.Flags |= ffSyntax
	}
	if f.Synthetic == "package initializer" && f.Name() == "init" {
		ff.Flags |= ffPkgInit
	}
	if e.entries[f] {
		ff.Flags |= ffEntry
	}
	if e.members[f] {
		ff.Flags |= ffMember
	}
	if f.Object() != nil {
		ff.Flags |= ffObject
	}
	if f.Signature.Recv() != nil {
		ff.Flags |= ffRecv
	} else {
		ff.Sig = e.str(e.keys.sig(f.Signature))
	}
	if len(f.Params) > 0 {
		ff.Flags |= ffBody
		if vtaflow.IsFunction(f.Params[0].Type()) {
			ff.Flags |= ffParam0Func
		}
	}

	fn := &funcNodes{e: e, f: f, idx: make(map[vtaflow.Node]int32)}
	for _, p := range f.Params {
		ff.Params = append(ff.Params, fn.node(e.vb.NodeFromVal(p)))
	}
	res := f.Signature.Results()
	for i := 0; i < res.Len(); i++ {
		ff.Results = append(ff.Results, fn.node(e.vb.ResultVar(f, i)))
	}

	edges, calls := e.vb.Function(f)
	for _, ed := range edges {
		ff.Edges = append(ff.Edges, fn.node(ed.Src), fn.node(ed.Dst))
	}
	for _, c := range calls {
		if cf, ok := e.call(fn, c); ok {
			ff.Calls = append(ff.Calls, cf)
		}
	}

	refs := make(map[*ssa.Function]bool)
	var buf [10]*ssa.Value
	for _, b := range f.Blocks {
		for _, instr := range b.Instrs {
			for _, op := range instr.Operands(buf[:0]) {
				if g, ok := (*op).(*ssa.Function); ok && !refs[g] {
					refs[g] = true
					e.add(g)
					ff.Refs = append(ff.Refs, e.str(e.keys.fn(g)))
				}
			}
		}
	}
	ff.Nodes = fn.nodes
	ff.Hash = e.hash(&ff)
	key := e.facts.Strs[ff.Key]
	if h, ok := e.emitted[key]; ok {
		// Two functions of this program under one key. SSA makes some
		// synthetic functions more than once (a wrapper for each of two
		// identical types, say): those are equal.
		if h != ff.Hash {
			e.keys.fail("two functions of %s share the key %q (the second is %s)", e.facts.Path, key, f)
		}
		return
	}
	e.emitted[key] = ff.Hash
	e.facts.Funcs = append(e.facts.Funcs, ff)
}

func (e *emitter) call(fn *funcNodes, c ssa.CallInstruction) (callFact, bool) {
	cc := c.Common()
	cf := callFact{Local: -1, Value: -1, Site: -1}
	switch {
	case cc.IsInvoke():
		cf.Kind = ckInvoke
		cf.Iface = e.iface(cc.Value.Type())
		cf.Method = e.str(cc.Method.Id())
		cf.MName = e.str(cc.Method.Name())
	case cc.StaticCallee() != nil:
		cf.Kind = ckStatic
		g := cc.StaticCallee()
		e.add(g)
		cf.Callee = e.str(e.keys.fn(g))
	default:
		if _, ok := cc.Value.(*ssa.Builtin); ok {
			return cf, false
		}
		cf.Kind = ckDynamic
		cf.Sig = e.str(e.keys.sig(cc.Signature()))
	}
	if cf.Kind != ckStatic {
		cf.Local = fn.node(e.vb.Local(cc.Value))
	}
	if cc.Method != nil {
		cf.Value = fn.node(e.vb.NodeFromVal(cc.Value))
	}
	for _, a := range cc.Args {
		cf.Args = append(cf.Args, fn.node(e.vb.NodeFromVal(a)))
	}
	if site, ok := c.(ssa.Value); ok {
		cf.Flags |= cfValue
		if tup, ok := site.Type().(*types.Tuple); ok {
			for i := 0; i < tup.Len(); i++ {
				cf.Tuple = append(cf.Tuple, fn.node(e.vb.IndexedLocal(site, tup.At(i).Type(), i)))
			}
		} else {
			cf.Site = fn.node(e.vb.NodeFromVal(site))
		}
	}
	if resolved(c) {
		cf.Flags |= cfResolved
	}
	cf.Name = e.str(cc.Value.Name())
	cf.RecvT = e.str(callRecvType(c))
	cf.File, cf.Line, cf.Col, cf.Off = e.pos(c.Pos())
	return cf, true
}

// hash is a hash of all of ff but its positions and the names it is
// shown by, with strings resolved, so that two programs' facts of the same
// function compare equal and facts of different functions do not. The
// names are left out because an instance is named after its type
// arguments as the program that made it wrote them, alias or not.
func (e *emitter) hash(ff *funcFact) uint64 {
	h := fnv.New64a()
	var b [8]byte
	ws := func(i int32) {
		h.Write([]byte(e.facts.Strs[i]))
		h.Write([]byte{0})
	}
	wi := func(i int32) {
		bin.LittleEndian.PutUint32(b[:4], uint32(i))
		h.Write(b[:4])
	}
	ws(ff.Key)
	ws(ff.Pkg)
	if ff.Flags&ffSyntax != 0 {
		// The symbol of a function without syntax is not matched with
		// any, and that of a wrapper for an unnamed type spells the type.
		ws(ff.Sym)
	}
	ws(ff.Sig)
	wi(int32(ff.Flags))
	for _, n := range ff.Nodes {
		wi(int32(n.Flags))
		ws(n.Key)
		ws(n.Init)
	}
	for _, s := range [][]int32{ff.Params, ff.Results, ff.Edges} {
		wi(int32(len(s)))
		for _, x := range s {
			wi(x)
		}
	}
	for _, r := range ff.Refs {
		ws(r)
	}
	for _, c := range ff.Calls {
		wi(int32(c.Kind))
		wi(int32(c.Flags))
		ws(c.Callee)
		if c.Kind == ckInvoke {
			ws(e.facts.Ifaces[c.Iface].Key)
		}
		ws(c.Method)
		ws(c.Sig)
		wi(c.Local)
		wi(c.Value)
		wi(c.Site)
		for _, s := range [][]int32{c.Args, c.Tuple} {
			wi(int32(len(s)))
			for _, x := range s {
				wi(x)
			}
		}
	}
	return h.Sum64()
}
