// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package g declares generic types whose methods only generic code calls,
// so no instance of them exists. Class hierarchy analysis over the
// functions of the program still takes the methods as declared for callees
// of an interface call.
package g

import "example.com/genericcha/hook"

type Box[T any] struct{ v T }

func (b *Box[T]) String() string { hook.Ptr = hook.MakePtr{}; return "" }

func Show[T any](b *Box[T]) string { return b.String() }

type Val[K comparable, V any] struct{ m map[K]V }

func (v Val[K, V]) Name() string { hook.Val = hook.MakeVal{}; return "" }

func Name[K comparable, V any](v Val[K, V]) string { return v.Name() }

// The interface needs a method the type has from an embedded one.
type base struct{}

func (base) Left() int { return 0 }

type Half[T any] struct {
	base
	v T
}

func (h *Half[T]) Right() int { hook.Embed = hook.MakeEmbed{}; return 0 }

func Right[T any](h *Half[T]) int { return h.Right() }

// Reset has another signature than hook.Resetter wants, so it is no callee.
type Off[T any] struct{ v T }

func (o *Off[T]) Reset(n T) { hook.Two = hook.MakeTwo{} }

func Reset[T any](o *Off[T], n T) { o.Reset(n) }
