// Package h refers to g and k only in the bodies of generic functions.
package h

import (
	"example.com/mixed/g"
	"example.com/mixed/k"
)

func Wrap[T any](x T) {
	g.Apply(x, func(T) { k.Do() })
}

func Runner[T any](x T) g.Runner { return g.R3[T]{V: x} }

func Deep[T any](x T) { var i interface{ M2() } = k.T{}; i.M2() }
