// Package g declares generic functions, so the streaming route keeps it
// from source, without the bodies of its other functions.
package g

import (
	"iter"

	"example.com/mixed/sink"
)

type Runner interface{ Run() }

type R1[T any] struct{ V T }

func (R1[T]) Run()   { sink.S01() }
func (*R1[T]) PRun() { sink.S02() }

type R2[T any] struct{ V T }

func (R2[T]) Run() { sink.S56() }

type R3[T any] struct{ V T }

func (R3[T]) Run() { sink.S57() }

type R4[T any] struct{ V T }

func (R4[T]) Run() { sink.S58() }

// MakeRunner makes its interface value inside the instance.
func MakeRunner[T any](v T) Runner { return R4[T]{v} }

func Apply[T any](x T, f func(T)) { f(x) }

// Hook's initializer is dropped from the syntax other programs see.
var Hook = func() { sink.S03() }

func CallHook() { Hook() }

func CallM[T interface{ M() }](x T) { x.M() }

type Plain struct{}

func (Plain) M() { sink.S04() }

// GM is a generic method.
func (Plain) GM[P any](x P, f func(P)) { f(x) }

func Seq[T any](xs ...T) iter.Seq[T] {
	return func(yield func(T) bool) {
		for _, x := range xs {
			if !yield(x) {
				return
			}
		}
	}
}

type Stack[T any] struct{ xs []T }

func (s *Stack[T]) Push(x T) { s.xs = append(s.xs, x) }
func (s *Stack[T]) Pop() T {
	x := s.xs[len(s.xs)-1]
	s.xs = s.xs[:len(s.xs)-1]
	return x
}

func Map[T, U any](xs []T, f func(T) U) []U {
	var out []U
	for _, x := range xs {
		out = append(out, f(x))
	}
	return out
}

// Later returns a closure of an instance that calls a closure.
func Later[T any](x T, f func(T)) func() {
	return func() {
		g := func() { f(x) }
		g()
	}
}

type Tree[T any] struct {
	L, R *Tree[T]
	V    T
}

func (t *Tree[T]) Walk(f func(T)) {
	if t == nil {
		return
	}
	t.L.Walk(f)
	f(t.V)
	t.R.Walk(f)
}

// plainHelper is not generic: other programs see it without a body.
func plainHelper() { sink.S59() }

func ViaHelper[T any](x T) { plainHelper() }

type hiddenImpl struct{}

func (hiddenImpl) Run() { sink.S60() }

// NewHidden is not generic; its interface value is made in a body other
// programs do not see.
func NewHidden() Runner { return hiddenImpl{} }

func RunIt[T Runner](x T) { x.Run() }

var registry []Runner

func Register[T Runner](x T) { registry = append(registry, x) }

func RunRegistered() {
	for _, r := range registry {
		r.Run()
	}
}

type GB[T any] struct{ V T }

// Conv is a generic method of a generic type, with a type of its own.
func (b GB[T]) Conv[U any](f func(T) U) U {
	type loc struct{ u U }
	l := loc{f(b.V)}
	return l.u
}

// Boxed returns a value of a type that each instance of the method has
// for itself.
func (b GB[T]) Boxed[U interface{ M() }](u U) any {
	type loc struct{ Inner U }
	return loc{u}
}

func (b GB[T]) CallBoxed[U interface{ M() }](u U) {
	type loc struct{ Inner U }
	var x any = b.Boxed(u)
	if l, ok := x.(loc); ok {
		l.Inner.M()
	}
	u.M()
}
