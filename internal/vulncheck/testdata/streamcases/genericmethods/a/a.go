// Copyright 2027 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package a

import "example.com/genericmethods/sink"

// Tx is not generic, and has generic methods.
type Tx struct{ log func() }

func NewTx(f func()) *Tx { return &Tx{f} }

func (t *Tx) Query[T any](dst *T) error { t.log(); return nil }

func (t Tx) Each[K comparable, V any](m map[K]V, f func(K, V)) {
	for k, v := range m {
		f(k, v)
	}
}

type T struct{}

func (T) Map[U any](f func(U)) { var u U; f(u) }

func S1(int)    { sink.B() }
func S2(string) { sink.C() }
func S3(int)    { sink.D() }
func S4(string) { sink.E() }

type unexported struct{}

func (unexported) Do[T any](v T) { sink.F() }

func Do[T any](v T) { unexported{}.Do(v) }
