// Copyright 2027 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package repo calls generic methods from generic code.
package repo

import "example.com/genericmethods/a"

func Load[T any](tx *a.Tx) (T, error) {
	var t T
	err := tx.Query(&t)
	return t, err
}

func All[V any](tx *a.Tx, m map[string]V, f func(V)) {
	tx.Each(m, func(_ string, v V) { f(v) })
}

// Unused is generic code that nothing instantiates.
func Unused[V any](tx *a.Tx, v V) { tx.Query(&v) }
