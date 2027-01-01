// Copyright 2027 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// The program calls sink.Next through two interfaces. iter[int] becomes an
// interface value only in a method of list[int], which SSA builds when
// ssautil.AllFunctions asks for the methods of list[int]: after it asked for
// the types of the program.
package main

import "example.com/streamcomplete/sink"

type Iter interface{ Next() }

type List interface{ Iter() Iter }

type list[T any] struct{}

type iter[T any] struct{}

func (*list[T]) Iter() Iter { return &iter[T]{} }

func (*iter[T]) Next() { sink.Next() }

func main() {
	var l List = &list[int]{}
	l.Iter().Next()
}
