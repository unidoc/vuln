package g

import "example.com/m/g2"

type Box[T any] struct{ V T }

func (b Box[T]) Call() { any(b.V).(interface{ M() }).M() }

func (b *Box[T]) Get() T { return b.V }

func Map[T, U any](xs []T, f func(T) U) []U {
	var out []U
	for _, x := range xs {
		out = append(out, f(x))
	}
	return out
}

func CallAll[T interface{ M() }](xs []T) {
	for _, x := range xs {
		x.M()
	}
}

func Chain[T interface{ M() }](x T) { g2.Inner(x) }

func Lazy[T interface{ M() }](x T) func() { return func() { x.M() } }

func Local[T interface{ M() }](x T) any {
	type wrap struct{ v T }
	return wrap{x}
}

var hidden = func() {}

func NonGeneric() { hidden() }
