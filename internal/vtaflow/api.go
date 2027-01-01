// Copyright 2026 The Go Authors. All rights reserved.
// Copyright 2026 UniDoc ehf. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package vtaflow exposes the type flow rules of
// golang.org/x/tools/go/callgraph/vta one function at a time, so that a
// client can store the flows and build the propagation graph elsewhere.
package vtaflow

import (
	"go/types"

	"golang.org/x/tools/go/ssa"
)

// Node is a node of the type propagation graph.
type Node = node

// Edge is a flow from Src to Dst.
type Edge struct{ Src, Dst Node }

// Kind tells the kinds of Node apart.
type Kind uint8

const (
	KConstant Kind = iota + 1
	KPointer
	KMapKey
	KMapValue
	KSliceElem
	KChannelElem
	KField
	KGlobal
	KLocal
	KIndexedLocal
	KFunction
	KResultVar
	KNestedPtrInterface
	KNestedPtrFunction
	KPanicArg
	KRecoverReturn
)

// Builder computes flows. It keeps a canonical form of each type, so one
// Builder must serve all functions of a program.
type Builder struct{ b builder }

// Function returns the flows of f's instructions and f's call sites
// other than calls of recover. The flows between a call site and its
// callees are not included.
func (B *Builder) Function(f *ssa.Function) ([]Edge, []ssa.CallInstruction) {
	B.b.edges, B.b.calls = nil, nil
	B.b.fun(f)
	return B.b.edges, B.b.calls
}

// NodeFromVal returns the node of a value, as an operand of a flow.
func (B *Builder) NodeFromVal(v ssa.Value) Node { return B.b.representative(B.b.nodeFromVal(v)) }

// Local returns the node vta looks a call's callees up on.
func (B *Builder) Local(v ssa.Value) Node { return B.b.representative(local{val: v}) }

// IndexedLocal returns the node of the i'th component of tuple value v.
func (B *Builder) IndexedLocal(v ssa.Value, t types.Type, i int) Node {
	return B.b.representative(indexedLocal{val: v, typ: t, index: i})
}

// ResultVar returns the node of the i'th result of f.
func (B *Builder) ResultVar(f *ssa.Function, i int) Node { return resultVar{f: f, index: i} }

func HasInFlow(n Node) bool        { return hasInFlow(n) }
func IsReference(n Node) bool      { return isReferenceNode(n) }
func IsFunction(t types.Type) bool { return isFunction(t) }

// InitialType reports whether n starts with its own type, and that type.
func InitialType(n Node) (types.Type, *ssa.Function, bool) {
	if !hasInitialTypes(n) {
		return nil, nil, false
	}
	if fn, ok := n.(function); ok {
		return n.Type(), fn.f, true
	}
	return n.Type(), nil, true
}

func hasInitialTypes(n node) bool {
	switch n.(type) {
	case panicArg, recoverReturn, nestedPtrFunction, nestedPtrInterface:
		return false
	default:
		return !types.IsInterface(n.Type())
	}
}

// Info describes a node.
type Info struct {
	Kind   Kind
	Type   types.Type    // type the node is keyed by, if any
	Val    ssa.Value     // KLocal, KIndexedLocal
	Index  int           // KField, KIndexedLocal, KResultVar
	Func   *ssa.Function // KFunction, KResultVar
	Global *ssa.Global   // KGlobal
}

func Describe(n Node) Info {
	switch n := n.(type) {
	case constant:
		return Info{Kind: KConstant, Type: n.typ}
	case pointer:
		return Info{Kind: KPointer, Type: n.typ}
	case mapKey:
		return Info{Kind: KMapKey, Type: n.typ}
	case mapValue:
		return Info{Kind: KMapValue, Type: n.typ}
	case sliceElem:
		return Info{Kind: KSliceElem, Type: n.typ}
	case channelElem:
		return Info{Kind: KChannelElem, Type: n.typ}
	case field:
		return Info{Kind: KField, Type: n.StructType, Index: n.index}
	case global:
		return Info{Kind: KGlobal, Global: n.val}
	case local:
		return Info{Kind: KLocal, Val: n.val}
	case indexedLocal:
		return Info{Kind: KIndexedLocal, Val: n.val, Index: n.index, Type: n.typ}
	case function:
		return Info{Kind: KFunction, Func: n.f}
	case resultVar:
		return Info{Kind: KResultVar, Func: n.f, Index: n.index}
	case nestedPtrInterface:
		return Info{Kind: KNestedPtrInterface, Type: n.typ}
	case nestedPtrFunction:
		return Info{Kind: KNestedPtrFunction, Type: n.typ}
	case panicArg:
		return Info{Kind: KPanicArg}
	case recoverReturn:
		return Info{Kind: KRecoverReturn}
	}
	panic("unknown node")
}
