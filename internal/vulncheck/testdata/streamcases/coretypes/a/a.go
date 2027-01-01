// Copyright 2027 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package a has type parameters whose constraints combine type terms and
// other interfaces, and values of which are indexed, sent, received,
// converted and dereferenced.
package a

import (
	"fmt"

	"example.com/coretypes/sink"
)

type Hash interface {
	comparable
	~[32]byte
}

func Hex[H Hash](h H) string {
	sink.A()
	s := ""
	for i := range h {
		s += string(rune(h[i]))
	}
	return s
}

type Chan interface {
	fmt.Stringer
	~chan func()
}

func First[T Chan](h T) { f := <-h; f() }

func Send[T Chan](h T, f func()) { h <- f }

func Select[T Chan](h T) {
	select {
	case f := <-h:
		f()
	default:
	}
}

type Funcs interface {
	fmt.Stringer
	~[2]func()
}

func Call[T Funcs](fs T) { fs[1]() }

type Slice interface {
	fmt.Stringer
	~[]func()
}

func CallAll[S Slice](s S) {
	for i := range s {
		s[i]()
	}
	for _, f := range s {
		f()
	}
}

type Rec struct{ F func() }

type St interface{ Do() }

func (*Rec) Do() {}

func Field[P interface {
	*Rec
	St
}](p P) {
	(*p).F()
}

func Conv[T interface {
	fmt.Stringer
	~[]byte | ~string
}](v T) []byte {
	return []byte(v)
}

type C chan func()

func (C) String() string { return "" }

type S []func()

func (S) String() string { return "" }

type F [2]func()

func (F) String() string { return "" }

type B string

func (B) String() string { return "" }

type Engine struct{}

func (*Engine) Start() { sink.F() }

// Start takes a method value of P. Class hierarchy analysis takes the
// function SSA makes for it for a callee of every call of a func(), and no
// type but *T implements P in it.
func Start[T any, P interface {
	*T
	Start()
}]() {
	P(new(T)).Start()
	f := P(new(T)).Start
	f()
}
