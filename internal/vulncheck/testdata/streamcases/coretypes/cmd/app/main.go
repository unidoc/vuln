// Copyright 2027 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"example.com/coretypes/a"
	"example.com/coretypes/sink"
)

type commit [32]byte

func main() {
	a.Hex(commit{})
	c := make(a.C, 2)
	a.Send(c, sink.B)
	a.First(c)
	a.Select(c)
	a.Call(a.F{nil, sink.C})
	a.CallAll(a.S{sink.D})
	a.Field(&a.Rec{F: sink.E})
	a.Conv(a.B(""))
}
