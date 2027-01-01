// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"example.com/localnested/g"
	"example.com/localnested/sink"
)

func main() {
	_ = g.Wrap(1)
	_ = g.Wrap("")
	_ = g.Deep(1)
	_ = g.Deep([]string{})
	_ = g.Twice(1, 1)
	_ = g.Twice(g.Emb[int]{}, 1)
	_ = new(g.Box[int]).Open()()
	_ = new(g.Box[string]).Open()()
	g.Make(1).Run()
	g.Make("").Run()
	g.Blank("")
	g.Say(nil)
	sink.Main()
}
