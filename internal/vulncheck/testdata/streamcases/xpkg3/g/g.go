package g

type List[T any] struct{ items []T }

func (l *List[T]) Add(x T) { l.items = append(l.items, x) }

func (l *List[T]) Do(f func(T)) {
	for _, x := range l.items {
		f(x)
	}
}

type Emb[T interface{ M() }] struct{ In T }

func (e Emb[T]) M() { e.In.M() }

func Wrap[T interface{ M() }](x T) interface{ M() } {
	type wrap struct{ Emb[T] }
	return wrap{Emb[T]{x}}
}

func Keep[T any](x T) any { return x }
