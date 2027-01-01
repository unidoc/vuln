// Package gt declares generic types and no generic function or method.
package gt

type Pair[K comparable, V any] struct {
	K K
	V V
}

type Fn[T any] func(T)

type Iface[T any] interface{ Get() T }

type Holder[T any] struct{ F func() T }
