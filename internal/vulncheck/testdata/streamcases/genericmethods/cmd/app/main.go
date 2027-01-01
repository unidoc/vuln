// Copyright 2027 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"example.com/genericmethods/a"
	"example.com/genericmethods/repo"
	"example.com/genericmethods/sink"
)

func main() {
	tx := a.NewTx(sink.A)
	repo.Load[int](tx)
	repo.Load[string](tx)
	repo.All(tx, map[string]int{"": 1}, func(int) { sink.G() })
	// A method value and a method expression with two type arguments each.
	f, g := a.T{}.Map[int], a.T{}.Map[string]
	f(a.S1)
	g(a.S2)
	h, i := a.T.Map[int], a.T.Map[string]
	h(a.T{}, a.S3)
	i(a.T{}, a.S4)
	a.Do(1)
}
