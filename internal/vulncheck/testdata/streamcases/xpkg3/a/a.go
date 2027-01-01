package a

import "example.com/o/sink"

type I interface{ M() }

type J interface {
	I
	N()
}

type T struct{}

func (T) M() { sink.T01() }
func (T) N() { sink.T02() }

type E = T

type hid interface{ secret() }

type Sealed interface {
	I
	hid
}

type sealed struct{}

func (sealed) M()      { sink.T03() }
func (sealed) secret() { sink.T04() }

func NewSealed() Sealed { return sealed{} }

func Open(s Sealed) { s.secret() }

type Holder struct{ J }

var Nested = func() func() { return func() { sink.T05() } }()

var Table = map[string]map[int][]func(){"a": {1: {sink.T06}}}

var Funcs = [2]func(){sink.T07, sink.T08}
