// Package gt declares generic types but no generic functions or methods.
package gt

type Holder[T any] struct{ Item T }

type Fn[T any] func(T)

type Src[T any] interface{ Next() T }
