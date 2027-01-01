package dep

import "example.com/l/sink"

type I interface{ M() }

type T struct{}

func (T) Exported()   { sink.T01() }
func (*T) PExported() { sink.T02() }

type impl struct{}

func (impl) M() { sink.T03() }

func New() I { return impl{} }

type Base struct{}

func (Base) Promoted() { sink.T04() }

var Hook func()

type other struct{}

func (other) M() { sink.T12() }

// Keep converts other to I in a function nothing calls.
func Keep() I { return other{} }
