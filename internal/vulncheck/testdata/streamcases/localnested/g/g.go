// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package g declares, in generic functions, local types that only another
// local type names. They become types of the program at run time through
// that one, with no instruction of the function using them.
package g

import "example.com/localnested/sink"

type Runner interface{ Run() }

type Emb[T any] struct{ V T }

func (Emb[T]) Run() { sink.Inner() }

func Wrap[T any](v T) any {
	type inner struct{ v T }
	type outer struct{ in []inner }
	return outer{}
}

// Deep nests them in every kind of type, and itself.
func Deep[T any](v T) any {
	type leaf struct{ Emb[T] }
	type link struct {
		next *link
		leaf map[string]leaf
	}
	type fn func(a [2]link, b ...chan leaf) (c struct{ l *leaf }, err error)
	type iface interface{ M(fn) leaf }
	type top struct {
		f fn
		i iface
		p Emb[*leaf]
	}
	return &top{}
}

// Twice passes a local type to an instance of itself.
func Twice[T any](v T, n int) any {
	type cell struct{ v T }
	type row struct{ cells []cell }
	if n > 0 {
		return Once(row{}, 0)
	}
	return row{}
}

func Once[T any](v T, n int) any {
	type cell struct{ v T }
	type row struct{ cells []cell }
	return row{}
}

type Box[T any] struct{ v T }

// Open does it in a method, and in a function literal.
func (b *Box[T]) Open() func() any {
	return func() any {
		type part struct{ Emb[T] }
		type parts struct{ all []*part }
		sink.Method()
		return parts{}
	}
}

// Make uses the nested type by its interface.
func Make[T any](v T) Runner {
	type part struct{ Emb[T] }
	type holder struct{ p *part }
	h := holder{&part{}}
	return h.p
}

type Said interface{ Said() }

type said[T any] struct{ V T }

func (said[T]) Said() { sink.Blank() }

// Blank is called for an int by a blank function alone: SSA builds the
// instance, though no function of the program refers to it, and its types
// are types of the program.
func Blank[T any](v T) any {
	type item struct{ said[T] }
	type list struct{ items []item }
	return list{}
}

func _() { Blank(1) }

func Say(s Said) { s.Said() }
