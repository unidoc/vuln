package g2

func Inner[T interface{ M() }](x T) { x.M() }

type Opt[T any] struct {
	V  T
	Ok bool
}

func (o Opt[T]) Do(f func(T)) {
	if o.Ok {
		f(o.V)
	}
}
