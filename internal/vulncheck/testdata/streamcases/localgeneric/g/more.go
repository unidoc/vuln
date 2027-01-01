package g

import "example.com/p/sink"

// Rec declares a local type that refers to itself.
func Rec[T interface{ M() }](x T) interface{ M() } {
	type node struct {
		Emb[T]
		next *node
	}
	n := &node{Emb: Emb[T]{x}}
	n.next = n
	return n.next
}

// Via is instantiated with types that are local to instances of Arg, and
// declares a local type of its own.
func Via[U interface{ M() }](u U) interface{ M() } {
	type inner struct{ Emb[U] }
	return inner{Emb[U]{u}}
}

// Arg passes a local type on as a type argument.
func Arg[T interface{ M() }](x T) interface{ M() } {
	type wrap struct{ Emb[T] }
	return Via(wrap{Emb[T]{x}})
}

// LocalGen declares a local generic type.
func LocalGen[T interface{ M() }](x T) interface{ M() } {
	type pair[A any] struct {
		Emb[T]
		a A
	}
	return pair[int]{Emb[T]{x}, 0}
}

// Holder declares a local type in a method of a generic type.
type Holder[T interface{ M() }] struct{ V T }

func (h Holder[T]) Wrap() interface{ M() } {
	type w struct{ Emb[T] }
	return w{Emb[T]{h.V}}
}

type l1 struct{}

func (l1) M() { sink.T18() }

type l2 struct{}

func (l2) M() { sink.T19() }

// Local instantiates generic functions with local types in their own
// package, whose program also holds the generic bodies.
func Local() {
	Cross(l1{}).M()
	Cross(l2{}).M()
	var x any = l1{}
	Single(x, 1)
	Single(x, "")
}

// IfaceIn declares a local interface in a function literal.
func IfaceIn[T any](x any, v T) func() {
	return func() {
		type putter interface{ Put(T) }
		if p, ok := x.(putter); ok {
			p.Put(v)
		}
	}
}
