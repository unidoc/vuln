// Package lib is scanned as a library.
package lib

import (
	"example.com/mixed/g"
	"example.com/mixed/sink"
)

type impl struct{}

// Exported is an exported method of an unexported type.
func (impl) Exported() { sink.S66() }

func New() interface{ Exported() } { return impl{} }

func Gen[T any](x T) { g.Apply(x, func(T) { sink.S67() }) }

type Box[T any] struct{ V T }

func (Box[T]) Method() { sink.S68() }

type Opt func(*cfg)

type cfg struct{ f func() }

func With() Opt { return func(c *cfg) { c.f = func() { sink.S69() } } }

func Use(opts ...Opt) {
	var c cfg
	for _, o := range opts {
		o(&c)
	}
	if c.f != nil {
		c.f()
	}
}
