// Copyright 2027 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package a

import (
	"io"

	"example.com/methodvalues/sink"
)

type Put struct{}

func (Put) Put(string) { sink.A() }

type Get struct{}

func (Get) Get() any { sink.B(); return nil }

// Use spells the interface another way than main does.
func Use(v interface{ Get() any }) func() any { return v.Get }

type Named struct{}

func (Named) Name() { sink.C() }

type Int = int

type Namer interface{ Name() }

// Mk makes the unnamed type that main also makes, spelled another way.
func Mk() Namer {
	return struct {
		Named
		N Int
	}{}
}

// Quiet is only closed by Keep's method value, which nothing calls.
type Quiet struct{}

func (Quiet) Close() error { sink.D(); return nil }

func Keep(c io.Closer) { _ = c.Close }

func KeepExpr(c io.Closer) { f := io.Closer.Close; _, _ = f, c }

type Loud struct{}

func (Loud) Close() error { sink.E(); return nil }
