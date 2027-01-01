// Copyright 2027 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"io"

	"example.com/methodvalues/a"
)

func f(v interface{ Put(key string) }) func(string)  { return v.Put }
func g(v interface{ Put(name string) }) func(string) { return v.Put }

func use(v interface{ Get() interface{} }) func() any { return v.Get }

func twice(c io.Closer) {
	x, y := c.Close, c.Close
	_ = x
	y()
}

func main() {
	f(a.Put{})("a")
	g(a.Put{})("b")
	use(a.Get{})()
	a.Use(a.Get{})()
	var n a.Namer = struct {
		a.Named
		N int
	}{}
	n.Name()
	a.Mk().Name()
	a.Keep(a.Quiet{})
	a.KeepExpr(a.Quiet{})
	var c io.Closer = a.Loud{}
	c.Close()
	h := c.Close
	h()
	e := io.Closer.Close
	e(c)
	twice(c)
}
