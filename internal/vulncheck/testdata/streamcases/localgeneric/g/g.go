package g

type Emb[T interface{ M() }] struct{ In T }

func (e Emb[T]) M() { e.In.M() }

// Cross is instantiated once in each of two packages.
func Cross[T interface{ M() }](x T) interface{ M() } {
	type wrap struct{ Emb[T] }
	return wrap{Emb[T]{x}}
}

// Iface declares a local interface whose method signature depends on T.
func Iface[T any](x any, v T) {
	type taker interface{ Take(T) }
	if t, ok := x.(taker); ok {
		t.Take(v)
	}
}

// Closure declares the local type in a closure.
func Closure[T interface{ M() }](x T) func() interface{ M() } {
	return func() interface{ M() } {
		type wrap struct{ Emb[T] }
		return wrap{Emb[T]{x}}
	}
}

// Plain embeds a type that does not depend on T.
func Plain[T any](x T, e interface{ M() }) interface{ M() } {
	type wrap struct {
		Any
		v T
	}
	return wrap{e, x}
}

type Any = interface{ M() }

// Single is instantiated once in the whole program.
func Single[T any](x any, v T) {
	type handler interface{ Handle(T) }
	if h, ok := x.(handler); ok {
		h.Handle(v)
	}
}
