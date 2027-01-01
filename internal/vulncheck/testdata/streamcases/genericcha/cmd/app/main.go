// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	_ "example.com/genericcha/g"
	"example.com/genericcha/hook"
)

type lit struct{}

func (lit) String() string { return "" }
func (lit) Name() string   { return "" }
func (lit) Left() int      { return 0 }
func (lit) Right() int     { return 0 }
func (lit) Reset(int)      {}

func run(m hook.Maker) {
	if m != nil {
		m.Make().Run()
	}
}

func main() {
	var s hook.Stringer = lit{}
	_ = s.String()
	var n hook.Namer = lit{}
	_ = n.Name()
	var p hook.Pair = lit{}
	_ = p.Right()
	var r hook.Resetter = lit{}
	r.Reset(1)
	run(hook.Ptr)
	run(hook.Val)
	run(hook.Embed)
	run(hook.Two)
}
