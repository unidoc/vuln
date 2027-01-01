package gen

func Do[T interface{ M() }](x T) { x.M() }

type Set[T comparable] map[T]struct{}

func (s Set[T]) Each(f func(T)) {
	for k := range s {
		f(k)
	}
}
