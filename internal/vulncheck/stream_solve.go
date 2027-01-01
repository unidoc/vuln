// Copyright 2026 The Go Authors. All rights reserved.
// Copyright 2026 UniDoc ehf. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"bufio"
	"context"
	"encoding/gob"
	"fmt"
	"hash/maphash"
	"os"
	"slices"
)

// solver repeats callGraph (utils.go) over the facts of a streaming scan:
// a forward slice with class hierarchy analysis, a round of VTA over the
// slice, a second slice and a second round. Functions, types and
// propagation nodes are integers; nothing of go/types or SSA is in memory.
type solver struct {
	seed maphash.Seed

	funcID, typeID, sigID, nameID, ifaceID, nodeID map[uint64]int32

	funcs    []sfunc
	pkgs     []string
	pkgIdx   map[string]int32
	fileStrs []string // fact file names

	nodeFlags []uint8
	nodeInit  []int32 // 0: none; t+1: type t; -(f+1): function f

	ints  []int32 // params, results, edges, refs, call arguments
	calls []scall

	tables   map[int32][]tmethod
	generics []tmethod      // methods of generic types as declared: Name is the receiver's type
	listed   map[int32]bool // types whose methods ssautil.AllFunctions would list
	ifaces   [][]methodFact // by interface id; method ids are name ids, sigs sig ids

	// The types that implement an interface whose type set is given by a list.
	ifaceTypes map[int32][]int32

	entries   []int32
	undefined []int32 // functions named in the facts that have none

	// class hierarchy analysis
	methodsByID map[int32][]tmethod // by method id: Sig unused, Name is the type
	typeMethod  map[uint64][]int32  // type, method id -> signatures
	genericSigs map[uint64][]int32  // the same, of generics
	typeName    map[uint64][]int32  // type, method name -> functions
	implMemo    map[uint64]bool
	chaMemo     map[uint64][]int32
	bySig       map[int32][]int32

	log func(format string, args ...any)
}

type sfunc struct {
	flags             uint16
	defined           bool
	hash              uint64 // of the facts, to tell a repeated body from another one
	sig, pkg          int32
	sym               string
	file, idx         int32
	paramOff, nParams int32
	resOff, nRes      int32
	edgeOff, nEdges   int32
	refOff, nRefs     int32
	callOff, nCalls   int32
}

type scall struct {
	kind, flags        uint8
	callee             int32 // ckStatic: function; ckInvoke: interface; ckDynamic: signature
	mid, mname         int32
	local, value, site int32
	argOff, nArgs      int32
	tupOff, nTup       int32
}

type tmethod struct{ Name, ID, Sig, Func int32 }

func newSolver() *solver {
	return &solver{
		seed:   maphash.MakeSeed(),
		funcID: make(map[uint64]int32), typeID: make(map[uint64]int32), sigID: make(map[uint64]int32),
		ifaceTypes: make(map[int32][]int32),
		nameID:     make(map[uint64]int32), ifaceID: make(map[uint64]int32), nodeID: make(map[uint64]int32),
		pkgIdx: make(map[string]int32), tables: make(map[int32][]tmethod), listed: make(map[int32]bool),
		genericSigs: make(map[uint64][]int32),
		log:         func(string, ...any) {},
	}
}

func intern(m map[uint64]int32, h uint64) int32 {
	if id, ok := m[h]; ok {
		return id
	}
	id := int32(len(m))
	m[h] = id
	return id
}

func (s *solver) fn(h uint64) int32 {
	id, ok := s.funcID[h]
	if !ok {
		id = int32(len(s.funcs))
		s.funcID[h] = id
		s.funcs = append(s.funcs, sfunc{sig: -1})
	}
	return id
}

func (s *solver) newNode(flags uint8, init int32) int32 {
	id := int32(len(s.nodeFlags))
	s.nodeFlags = append(s.nodeFlags, flags)
	s.nodeInit = append(s.nodeInit, init)
	return id
}

func readFacts(name string) (*pkgFacts, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var pf pkgFacts
	if err := gob.NewDecoder(bufio.NewReaderSize(f, 1<<16)).Decode(&pf); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return &pf, nil
}

// load adds one package's facts. Facts are joined by key: when two under
// one key disagree, two different things share the key, and load fails
// rather than keep one and lose the calls the other accounts for.
func (s *solver) load(name string) error {
	pf, err := readFacts(name)
	if err != nil {
		return err
	}
	fileIdx := int32(len(s.fileStrs))
	s.fileStrs = append(s.fileStrs, name)
	hs := make([]uint64, len(pf.Strs))
	for i, str := range pf.Strs {
		hs[i] = maphash.String(s.seed, str)
	}
	ifaceIDs := make([]int32, len(pf.Ifaces))
	for i, it := range pf.Ifaces {
		n := len(s.ifaceID)
		id := intern(s.ifaceID, hs[it.Key])
		ifaceIDs[i] = id
		ms := make([]methodFact, len(it.Methods))
		for j, m := range it.Methods {
			ms[j] = methodFact{ID: intern(s.nameID, hs[m.ID]), Sig: intern(s.sigID, hs[m.Sig])}
		}
		ts := make([]int32, len(it.Types))
		for j, t := range it.Types {
			ts[j] = intern(s.typeID, hs[t])
		}
		if int(id) == n {
			s.ifaces = append(s.ifaces, ms)
			if it.Closed {
				s.ifaceTypes[id] = ts
			}
		} else if have, closed := s.ifaceTypes[id]; !sameElems(s.ifaces[id], ms) || closed != it.Closed || closed && !sameElems(have, ts) {
			return collisionf("two interfaces with different methods or types share the key %q (the second is in %s)", pf.Strs[it.Key], pf.Path)
		}
	}
	for _, t := range pf.Tables {
		tid := intern(s.typeID, hs[t.Key])
		if t.Listed {
			s.listed[tid] = true
		}
		have := s.tables[tid]
	next:
		for _, m := range t.Methods {
			tm := tmethod{Name: intern(s.nameID, hs[m.Name]), ID: intern(s.nameID, hs[m.ID]), Sig: intern(s.sigID, hs[m.Sig]), Func: s.fn(hs[m.Func])}
			for _, h := range have {
				if h == tm {
					continue next
				}
				if h.ID == tm.ID {
					return collisionf("two types with different methods %s share the key %q (the second is in %s, with %s)",
						pf.Strs[m.ID], pf.Strs[t.Key], pf.Path, pf.Strs[m.Func])
				}
			}
			have = append(have, tm)
		}
		s.tables[tid] = have
	}
	for _, g := range pf.Generics {
		tid := intern(s.typeID, hs[g.Key])
		s.generics = append(s.generics, tmethod{Name: tid, ID: intern(s.nameID, hs[g.ID]), Func: s.fn(hs[g.Func])})
		for _, m := range g.Methods {
			k := uint64(tid)<<32 | uint64(uint32(intern(s.nameID, hs[m.ID])))
			s.genericSigs[k] = append(s.genericSigs[k], intern(s.sigID, hs[m.Sig]))
		}
	}
	for _, e := range pf.Entries {
		s.entries = append(s.entries, s.fn(hs[e]))
	}
	for i := range pf.Funcs {
		ff := &pf.Funcs[i]
		id := s.fn(hs[ff.Key])
		if s.funcs[id].defined {
			if s.funcs[id].hash == ff.Hash {
				continue // the same body again, from another package's program
			}
			return collisionf("two functions with different facts share the key %q (the second is %s %s, in the facts of %s)",
				pf.Strs[ff.Key], pf.Strs[ff.Pkg], pf.Strs[ff.Sym], pf.Path)
		}
		f := sfunc{flags: ff.Flags, defined: true, hash: ff.Hash, sig: -1, sym: pf.Strs[ff.Sym], file: fileIdx, idx: int32(i)}
		p := pf.Strs[ff.Pkg]
		pi, ok := s.pkgIdx[p]
		if !ok {
			pi = int32(len(s.pkgs))
			s.pkgs = append(s.pkgs, p)
			s.pkgIdx[p] = pi
		}
		f.pkg = pi
		if ff.Flags&ffRecv == 0 {
			f.sig = intern(s.sigID, hs[ff.Sig])
		}
		if ff.Flags&ffEntry != 0 {
			s.entries = append(s.entries, id)
		}
		// nodes
		local := make([]int32, len(ff.Nodes))
		for j, n := range ff.Nodes {
			var init int32
			switch {
			case n.Flags&nfInitType != 0:
				init = intern(s.typeID, hs[n.Init]) + 1
			case n.Flags&nfInitFunc != 0:
				init = -(s.fn(hs[n.Init]) + 1)
			}
			if n.Key == 0 {
				local[j] = s.newNode(n.Flags, init)
				continue
			}
			g, ok := s.nodeID[hs[n.Key]]
			if !ok {
				g = s.newNode(n.Flags, init)
				s.nodeID[hs[n.Key]] = g
			} else if s.nodeFlags[g] != n.Flags || s.nodeInit[g] != init {
				// What a node starts with follows from what it stands
				// for, so these are two nodes.
				return collisionf("two propagation nodes share the key %q (the second is in %s, in the facts of %s)",
					pf.Strs[n.Key], pf.Strs[ff.Key], pf.Path)
			}
			local[j] = g
		}
		ref := func(i int32) int32 {
			if i < 0 {
				return -1
			}
			return local[i]
		}
		put := func(xs []int32) (int32, int32) {
			off := int32(len(s.ints))
			for _, x := range xs {
				s.ints = append(s.ints, ref(x))
			}
			return off, int32(len(xs))
		}
		f.paramOff, f.nParams = put(ff.Params)
		f.resOff, f.nRes = put(ff.Results)
		f.edgeOff, f.nEdges = put(ff.Edges)
		f.refOff, f.nRefs = int32(len(s.ints)), int32(len(ff.Refs))
		for _, r := range ff.Refs {
			s.ints = append(s.ints, s.fn(hs[r]))
		}
		f.callOff, f.nCalls = int32(len(s.calls)), int32(len(ff.Calls))
		for _, c := range ff.Calls {
			sc := scall{kind: c.Kind, flags: c.Flags, local: ref(c.Local), value: ref(c.Value), site: ref(c.Site), mid: -1, mname: -1}
			switch c.Kind {
			case ckStatic:
				sc.callee = s.fn(hs[c.Callee])
			case ckInvoke:
				sc.callee = ifaceIDs[c.Iface]
				sc.mid = intern(s.nameID, hs[c.Method])
				sc.mname = intern(s.nameID, hs[c.MName])
			case ckDynamic:
				sc.callee = intern(s.sigID, hs[c.Sig])
			}
			sc.argOff, sc.nArgs = put(c.Args)
			sc.tupOff, sc.nTup = put(c.Tuple)
			s.calls = append(s.calls, sc)
		}
		// s.funcs may have grown in s.fn above.
		s.funcs[id] = f
	}
	return nil
}

// finish prepares class hierarchy analysis once all facts are loaded.
func (s *solver) finish() {
	s.methodsByID = make(map[int32][]tmethod)
	s.typeMethod = s.genericSigs
	s.typeName = make(map[uint64][]int32)
	s.implMemo = make(map[uint64]bool)
	s.chaMemo = make(map[uint64][]int32)
	s.bySig = make(map[int32][]int32)
	// Class hierarchy analysis offers as callees the functions that
	// ssautil.AllFunctions lists: the members of the packages, the methods
	// of the listed types, and the functions those refer to, and so on.
	all := make([]bool, len(s.funcs))
	var stack []int32
	push := func(f int32) {
		if !all[f] {
			all[f] = true
			stack = append(stack, f)
		}
	}
	for i := range s.funcs {
		if s.funcs[i].flags&ffMember != 0 {
			push(int32(i))
		}
	}
	for _, e := range s.entries {
		push(e)
	}
	for t, ms := range s.tables {
		if s.listed[t] {
			for _, m := range ms {
				push(m.Func)
			}
		}
	}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		b := &s.funcs[f]
		for _, g := range s.ints[b.refOff : b.refOff+b.nRefs] {
			push(g)
		}
	}
	for t, ms := range s.tables {
		for _, m := range ms {
			if all[m.Func] {
				s.methodsByID[m.ID] = append(s.methodsByID[m.ID], tmethod{Name: t, ID: m.ID, Func: m.Func})
			}
			k := uint64(t)<<32 | uint64(uint32(m.ID))
			s.typeMethod[k] = append(s.typeMethod[k], m.Sig)
			k = uint64(t)<<32 | uint64(uint32(m.Name))
			s.typeName[k] = append(s.typeName[k], m.Func)
		}
	}
	for _, g := range s.generics {
		if all[g.Func] {
			s.methodsByID[g.ID] = append(s.methodsByID[g.ID], g)
		}
	}
	for id := range s.funcs {
		f := &s.funcs[id]
		if !f.defined {
			s.undefined = append(s.undefined, int32(id))
			continue
		}
		if f.sig >= 0 && f.flags&ffPkgInit == 0 && all[id] {
			s.bySig[f.sig] = append(s.bySig[f.sig], int32(id))
		}
	}
	for _, fs := range s.bySig {
		slices.Sort(fs)
	}
}

func (s *solver) implements(t, iface int32) bool {
	k := uint64(t)<<32 | uint64(uint32(iface))
	if v, ok := s.implMemo[k]; ok {
		return v
	}
	ts, closed := s.ifaceTypes[iface]
	ok := !closed || slices.Contains(ts, t)
	for _, m := range s.ifaces[iface] {
		if !slices.Contains(s.typeMethod[uint64(t)<<32|uint64(uint32(m.ID))], m.Sig) {
			ok = false
			break
		}
	}
	s.implMemo[k] = ok
	return ok
}

// cha returns the callees class hierarchy analysis gives a call site,
// sorted.
func (s *solver) cha(c *scall) []int32 {
	switch c.kind {
	case ckDynamic:
		return s.bySig[c.callee]
	case ckInvoke:
		k := uint64(c.callee)<<32 | uint64(uint32(c.mid))
		if fs, ok := s.chaMemo[k]; ok {
			return fs
		}
		var fs []int32
		for _, m := range s.methodsByID[c.mid] {
			if s.implements(m.Name, c.callee) {
				fs = append(fs, m.Func)
			}
		}
		slices.Sort(fs)
		fs = slices.Compact(fs)
		s.chaMemo[k] = fs
		return fs
	}
	return nil
}

// undefinedKey returns the key of a function that has no facts.
func (s *solver) undefinedKey() string {
	for _, name := range s.fileStrs {
		pf, err := readFacts(name)
		if err != nil {
			return err.Error()
		}
		for _, str := range pf.Strs {
			if id, ok := s.funcID[maphash.String(s.seed, str)]; ok && id == s.undefined[0] {
				return str
			}
		}
	}
	return ""
}

// sameElems reports whether a and b, lists without repeats, hold the same.
func sameElems[E comparable](a, b []E) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// dynCallees holds the callees of the dynamic call sites after a round.
type dynCallees struct {
	off  []int32 // by call index; -1 when the site was not in the round
	n    []int32
	list []int32
}

func (r *dynCallees) at(c int32) []int32 {
	if r.off[c] < 0 {
		return nil
	}
	return r.list[r.off[c] : r.off[c]+r.n[c]]
}

// callees returns the callees of call index ci: from prev if given,
// otherwise from class hierarchy analysis.
func (s *solver) callees(ci int32, prev *dynCallees) []int32 {
	c := &s.calls[ci]
	if c.kind == ckStatic {
		return []int32{c.callee}
	}
	if prev != nil {
		return prev.at(ci)
	}
	return s.cha(c)
}

// slice is forwardSlice: the functions reachable from the entry points by
// calls and by references.
func (s *solver) slice(prev *dynCallees) []bool {
	in := make([]bool, len(s.funcs))
	var stack []int32
	push := func(f int32) {
		if !in[f] {
			in[f] = true
			stack = append(stack, f)
		}
	}
	for _, e := range s.entries {
		push(e)
	}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		b := &s.funcs[f]
		for _, g := range s.ints[b.refOff : b.refOff+b.nRefs] {
			push(g)
		}
		for ci := b.callOff; ci < b.callOff+b.nCalls; ci++ {
			for _, g := range s.callees(ci, prev) {
				push(g)
			}
		}
	}
	return in
}

type hub struct {
	recv, r1  int32
	p, pb, rt []int32
}

// vta is one round of vta.CallGraph over the functions in the slice.
func (s *solver) vta(ctx context.Context, in []bool, prev *dynCallees) (*dynCallees, error) {
	nNodes := int32(len(s.nodeFlags))
	var src, dst []int32
	edge := func(a, b int32) {
		if a >= 0 && b >= 0 {
			src = append(src, a)
			dst = append(dst, b)
		}
	}
	inflow := func(a, b int32) {
		if a >= 0 && b >= 0 && b < int32(len(s.nodeFlags)) && s.nodeFlags[b]&nfInFlow != 0 {
			edge(a, b)
		}
	}
	isRef := func(n int32) bool { return n >= 0 && s.nodeFlags[n]&nfRef != 0 }
	hubNode := func() int32 { n := nNodes; nNodes++; return n }

	direct := func(c *scall, g int32) {
		gf := &s.funcs[g]
		if !gf.defined {
			return
		}
		params := s.ints[gf.paramOff : gf.paramOff+gf.nParams]
		if len(params) > 0 {
			offset := 0
			if c.kind == ckInvoke {
				offset = 1
				if gf.flags&ffParam0Func != 0 {
					inflow(c.value, params[0])
				}
			}
			for i, a := range s.ints[c.argOff : c.argOff+c.nArgs] {
				if len(params) <= i+offset {
					break
				}
				p := params[i+offset]
				inflow(a, p)
				if isRef(p) && isRef(a) {
					inflow(p, a)
				}
			}
		}
		if c.flags&cfValue == 0 {
			return
		}
		res := s.ints[gf.resOff : gf.resOff+gf.nRes]
		if len(res) == 1 {
			inflow(res[0], c.site)
		} else {
			tup := s.ints[c.tupOff : c.tupOff+c.nTup]
			for i := 0; i < len(res) && i < len(tup); i++ {
				inflow(res[i], tup[i])
			}
		}
	}

	// In the first round every call site of one interface method (or of
	// one signature) has the same callees, so the sites and the callees
	// meet in hub nodes instead of pairwise. A hub has no type of its own,
	// so the types that reach any node are the same.
	hubs := make(map[uint64]*hub)
	viaHub := func(c *scall) {
		k := uint64(c.kind)<<60 | uint64(c.callee)<<30 | uint64(uint32(c.mid+1))
		h := hubs[k]
		offset := 0
		if c.kind == ckInvoke {
			offset = 1
		}
		if h == nil {
			h = &hub{recv: hubNode(), r1: hubNode()}
			hubs[k] = h
			slot := func(xs *[]int32, i int) int32 {
				for len(*xs) <= i {
					*xs = append(*xs, hubNode())
				}
				return (*xs)[i]
			}
			for _, g := range s.cha(c) {
				gf := &s.funcs[g]
				if !gf.defined {
					continue
				}
				params := s.ints[gf.paramOff : gf.paramOff+gf.nParams]
				if len(params) > 0 {
					if offset == 1 && gf.flags&ffParam0Func != 0 {
						inflow(h.recv, params[0])
					}
					for j := offset; j < len(params); j++ {
						p := params[j]
						if p < 0 {
							continue
						}
						if s.nodeFlags[p]&nfInFlow != 0 {
							edge(slot(&h.p, j-offset), p)
						}
						if isRef(p) {
							edge(p, slot(&h.pb, j-offset))
						}
					}
				}
				res := s.ints[gf.resOff : gf.resOff+gf.nRes]
				if len(res) == 1 {
					edge(res[0], h.r1)
				} else {
					for i, r := range res {
						edge(r, slot(&h.rt, i))
					}
				}
			}
		}
		if offset == 1 {
			edge(c.value, h.recv)
		}
		for i, a := range s.ints[c.argOff : c.argOff+c.nArgs] {
			if i < len(h.p) {
				edge(a, h.p[i])
			}
			if i < len(h.pb) && isRef(a) && s.nodeFlags[a]&nfInFlow != 0 {
				edge(h.pb[i], a)
			}
		}
		if c.flags&cfValue == 0 {
			return
		}
		inflow(h.r1, c.site)
		tup := s.ints[c.tupOff : c.tupOff+c.nTup]
		for i := 0; i < len(h.rt) && i < len(tup); i++ {
			inflow(h.rt[i], tup[i])
		}
	}

	if pn, ok := s.nodeID[maphash.String(s.seed, "panic")]; ok {
		if rn, ok := s.nodeID[maphash.String(s.seed, "recover")]; ok {
			edge(pn, rn)
		}
	}
	for f := range s.funcs {
		if !in[f] {
			continue
		}
		b := &s.funcs[f]
		es := s.ints[b.edgeOff : b.edgeOff+b.nEdges]
		for i := 0; i+1 < len(es); i += 2 {
			edge(es[i], es[i+1])
		}
		for ci := b.callOff; ci < b.callOff+b.nCalls; ci++ {
			c := &s.calls[ci]
			switch {
			case c.kind == ckStatic:
				direct(c, c.callee)
			case prev == nil:
				viaHub(c)
			default:
				for _, g := range prev.at(ci) {
					direct(c, g)
				}
			}
		}
	}
	s.log("vta: %d nodes (%d hubs), %d edges", nNodes, len(hubs), len(src))
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Predecessor lists.
	predOff := make([]int32, nNodes+1)
	for _, d := range dst {
		predOff[d+1]++
	}
	for i := int32(0); i < nNodes; i++ {
		predOff[i+1] += predOff[i]
	}
	preds := make([]int32, len(src))
	fill := make([]int32, nNodes)
	inGraph := make([]bool, nNodes)
	for i, d := range dst {
		preds[predOff[d]+fill[d]] = src[i]
		fill[d]++
		inGraph[d] = true
		inGraph[src[i]] = true
	}
	src, dst, fill = nil, nil, nil

	// Strongly connected components of the predecessor graph (Tarjan,
	// iteratively). A component is numbered after every component its
	// nodes have predecessors in.
	sccOf := make([]int32, nNodes)
	for i := range sccOf {
		sccOf[i] = -1
	}
	pre := make([]int32, nNodes)
	low := make([]int32, nNodes)
	onStack := make([]bool, nNodes)
	var stack []int32
	type frame struct{ n, i int32 }
	var frames []frame
	var sccStart []int32 // members of component k: sccNodes[sccStart[k]:sccStart[k+1]]
	var sccNodes []int32
	nextPre := int32(0)
	for root := int32(0); root < nNodes; root++ {
		if !inGraph[root] || pre[root] != 0 {
			continue
		}
		nextPre++
		pre[root], low[root] = nextPre, nextPre
		stack = append(stack, root)
		onStack[root] = true
		frames = append(frames, frame{root, predOff[root]})
		for len(frames) > 0 {
			fr := &frames[len(frames)-1]
			n := fr.n
			if fr.i < predOff[n+1] {
				m := preds[fr.i]
				fr.i++
				if pre[m] == 0 {
					nextPre++
					pre[m], low[m] = nextPre, nextPre
					stack = append(stack, m)
					onStack[m] = true
					frames = append(frames, frame{m, predOff[m]})
				} else if onStack[m] {
					low[n] = min(low[n], pre[m])
				}
				continue
			}
			frames = frames[:len(frames)-1]
			if len(frames) > 0 {
				p := frames[len(frames)-1].n
				low[p] = min(low[p], low[n])
			}
			if low[n] == pre[n] {
				id := int32(len(sccStart))
				sccStart = append(sccStart, int32(len(sccNodes)))
				for {
					w := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					onStack[w] = false
					sccOf[w] = id
					sccNodes = append(sccNodes, w)
					if w == n {
						break
					}
				}
			}
		}
	}
	sccStart = append(sccStart, int32(len(sccNodes)))
	pre, low, onStack = nil, nil, nil
	nScc := len(sccStart) - 1
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Types of each component: its nodes' own and its predecessors'.
	// A propagated type is a type (t) or a function (len(types)+f).
	nTypes := int32(len(s.typeID))
	mark := make([]int32, int(nTypes)+len(s.funcs))
	sets := make([][]int32, nScc)
	shared := make(map[uint64][][]int32)
	var total int
	for k := 0; k < nScc; k++ {
		stamp := int32(k + 1)
		var set []int32
		var ps [][]int32 // the distinct sets of the predecessors
		var psSeen map[*int32]bool
		own := false
		for _, n := range sccNodes[sccStart[k]:sccStart[k+1]] {
			if n < int32(len(s.nodeInit)) && s.nodeInit[n] != 0 {
				own = true
			}
			for _, m := range preds[predOff[n]:predOff[n+1]] {
				p := sets[sccOf[m]]
				if int(sccOf[m]) == k || len(p) == 0 {
					continue
				}
				if len(ps) < 8 {
					dup := false
					for _, q := range ps {
						if &q[0] == &p[0] {
							dup = true
							break
						}
					}
					if dup {
						continue
					}
				} else {
					if psSeen == nil {
						psSeen = make(map[*int32]bool)
						for _, q := range ps {
							psSeen[&q[0]] = true
						}
					}
					if psSeen[&p[0]] {
						continue
					}
					psSeen[&p[0]] = true
				}
				ps = append(ps, p)
			}
		}
		if !own && len(ps) == 1 {
			sets[k] = ps[0]
			continue
		}
		if !own && len(ps) == 0 {
			continue
		}
		add := func(x int32) {
			if mark[x] != stamp {
				mark[x] = stamp
				set = append(set, x)
			}
		}
		for _, n := range sccNodes[sccStart[k]:sccStart[k+1]] {
			if n < int32(len(s.nodeInit)) {
				if init := s.nodeInit[n]; init > 0 {
					add(init - 1)
				} else if init < 0 {
					add(nTypes + (-init - 1))
				}
			}
		}
		for _, p := range ps {
			for _, x := range p {
				add(x)
			}
		}
		// Share equal sets.
		var h uint64
		for _, x := range set {
			y := uint64(x) * 0x9E3779B97F4A7C15
			h += y ^ (y >> 29)
		}
		h ^= uint64(len(set)) << 48
		found := false
	candidates:
		for _, c := range shared[h] {
			if len(c) != len(set) {
				continue
			}
			for _, x := range c {
				if mark[x] != stamp {
					continue candidates // equal hash, another set
				}
			}
			sets[k] = c
			found = true
			break
		}
		if !found {
			set = slices.Clip(set)
			shared[h] = append(shared[h], set)
			sets[k] = set
			total += len(set)
		}
	}
	s.log("vta: %d components, %d distinct type sets holding %d types", nScc, len(shared), total)
	shared, mark, preds, predOff = nil, nil, nil, nil
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Resolve the dynamic call sites: the functions that reach the called
	// value, or the methods of the types that do, among the callees the
	// round started with.
	out := &dynCallees{off: make([]int32, len(s.calls)), n: make([]int32, len(s.calls))}
	for i := range out.off {
		out.off[i] = -1
	}
	type memoKey struct {
		set  *int32
		kind uint8
		a, b int32
	}
	memo := make(map[memoKey][2]int32)
	for f := range s.funcs {
		if !in[f] {
			continue
		}
		b := &s.funcs[f]
		for ci := b.callOff; ci < b.callOff+b.nCalls; ci++ {
			c := &s.calls[ci]
			if c.kind == ckStatic {
				continue
			}
			out.off[ci] = int32(len(out.list))
			if c.local < 0 || !inGraph[c.local] {
				continue
			}
			set := sets[sccOf[c.local]]
			if len(set) == 0 {
				continue
			}
			cands := s.callees(ci, prev)
			if len(cands) == 0 {
				continue
			}
			var mk memoKey
			if prev == nil {
				mk = memoKey{&set[0], c.kind, c.callee, c.mid}
				if r, ok := memo[mk]; ok {
					out.off[ci], out.n[ci] = r[0], r[1]
					continue
				}
			}
			start := len(out.list)
			try := func(g int32) {
				if _, ok := slices.BinarySearch(cands, g); ok {
					out.list = append(out.list, g)
				}
			}
			for _, x := range set {
				if x >= nTypes {
					try(x - nTypes)
				} else if c.kind == ckInvoke {
					for _, g := range s.typeName[uint64(x)<<32|uint64(uint32(c.mname))] {
						try(g)
					}
				}
			}
			got := out.list[start:]
			slices.Sort(got)
			got = slices.Compact(got)
			out.list = out.list[:start+len(got)]
			out.n[ci] = int32(len(got))
			if prev == nil {
				memo[mk] = [2]int32{out.off[ci], out.n[ci]}
			}
		}
	}
	return out, nil
}

// streamResult is the final call graph of a streaming scan, cut down to
// what calledVulnSymbols needs.
type streamResult struct {
	s     *solver
	final *dynCallees
	reach []bool // reachable from an entry point by calls
	via   []bool // called by a reachable function
}

// solve runs the two rounds.
func (s *solver) solve(ctx context.Context) (*streamResult, error) {
	var calls *dynCallees // of class hierarchy analysis at first
	for round := 1; round <= 2; round++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		in := s.slice(calls)
		s.log("slice %d: %d of %d functions", round, count(in), len(s.funcs))
		var err error
		if calls, err = s.vta(ctx, in, calls); err != nil {
			return nil, err
		}
	}

	res := &streamResult{s: s, final: calls}
	res.reach = make([]bool, len(s.funcs))
	res.via = make([]bool, len(s.funcs))
	var stack []int32
	for _, e := range s.entries {
		if !res.reach[e] {
			res.reach[e] = true
			stack = append(stack, e)
		}
	}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		b := &s.funcs[f]
		for ci := b.callOff; ci < b.callOff+b.nCalls; ci++ {
			for _, g := range s.callees(ci, calls) {
				res.via[g] = true
				if !res.reach[g] {
					res.reach[g] = true
					stack = append(stack, g)
				}
			}
		}
	}
	s.log("reachable by calls: %d functions", count(res.reach))
	return res, nil
}

func count(bs []bool) int {
	n := 0
	for _, b := range bs {
		if b {
			n++
		}
	}
	return n
}

// kept reports whether DeleteSyntheticNodes keeps f.
func (s *solver) kept(f int32) bool {
	return s.funcs[f].flags&(ffSyntax|ffPkgInit) != 0
}
