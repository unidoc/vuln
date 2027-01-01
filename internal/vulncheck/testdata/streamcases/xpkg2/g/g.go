package g

import "example.com/n/sink"

type List[T any] struct {
	items []T
	hook  func(T)
}

func (l *List[T]) Add(x T) {
	l.items = append(l.items, x)
	if l.hook != nil {
		l.hook(x)
	}
}

func (l *List[T]) OnAdd(f func(T)) { l.hook = f }

func (l *List[T]) Each(f func(T)) {
	for _, x := range l.items {
		f(x)
	}
}

func (l *List[T]) All() func(yield func(T) bool) {
	return func(yield func(T) bool) {
		for _, x := range l.items {
			if !yield(x) {
				return
			}
		}
	}
}

type Alias[T any] = List[T]

func Run[F ~func()](f F) { f() }

func Send[T any](c chan T, x T) { c <- x }

func Recv[T any](c chan T) T { return <-c }

func Ptr[T any](x T) *T { return &x }

func Switch[T any](x T) {
	switch v := any(x).(type) {
	case interface{ M() }:
		v.M()
	case func():
		v()
	}
}

func Default[T any, PT interface {
	*T
	M()
}]() {
	var x T
	PT(&x).M()
}

type Num interface{ ~int | ~string }

func Conv[T Num](x T) any { return x }

// nonGenericVar is a closure of a package that is kept from source.
var nonGenericVar = func() { sink.T07() }

type helper struct{}

func (helper) M() { sink.T08() }

func UsesPkg[T any](x T) {
	nonGenericVar()
	unexported()
	var i interface{ M() } = helper{}
	i.M()
	f := helper.M
	f(helper{})
}

func unexported() { sink.T09() }

func Twice[T interface{ M() }](x T) func() {
	return func() { x.M() }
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

type Pair[K comparable, V any] struct {
	Key K
	Val V
}

func (p Pair[K, V]) Apply(f func(K, V)) { f(p.Key, p.Val) }

type Embeds[T interface{ M() }] struct{ Inner T }

func (e Embeds[T]) M() { e.Inner.M() }
