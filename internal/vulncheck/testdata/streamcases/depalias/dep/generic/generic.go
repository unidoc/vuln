// Package generic declares a generic type, so the streaming route keeps its
// syntax.
package generic

import "example.com/dep/sink"

type Type[T any] struct{ v T }

func (Type[T]) M() { sink.Generic() }

type Beside struct{}

func (Beside) M() { sink.Beside() }
