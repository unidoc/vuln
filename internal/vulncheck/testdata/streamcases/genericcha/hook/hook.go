// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package hook holds what the methods of package g's generic types set.
package hook

import "example.com/genericcha/sink"

type Runner interface{ Run() }
type Maker interface{ Make() Runner }

type Stringer interface{ String() string }
type Namer interface{ Name() string }
type Resetter interface{ Reset(n int) }
type Pair interface {
	Left() int
	Right() int
}

var Ptr, Val, Embed, Two Maker

type MakePtr struct{}
type MakeVal struct{}
type MakeEmbed struct{}
type MakeTwo struct{}

func (MakePtr) Make() Runner   { return ptr{} }
func (MakeVal) Make() Runner   { return val{} }
func (MakeEmbed) Make() Runner { return embed{} }
func (MakeTwo) Make() Runner   { return two{} }

type ptr struct{}
type val struct{}
type embed struct{}
type two struct{}

func (ptr) Run()   { sink.Ptr() }
func (val) Run()   { sink.Val() }
func (embed) Run() { sink.Embed() }
func (two) Run()   { sink.Two() }
