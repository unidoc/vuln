package k

import (
	"example.com/o/a"
	"example.com/o/g"
	"example.com/o/q"
	"example.com/o/sink"
)

type X struct{}

func (X) M() { sink.T10() }

type Y struct{}

func (Y) M() { sink.T11() }

func Wrapped() (a.I, a.I) { return g.Wrap(X{}), g.Wrap(Y{}) }

func Local() any {
	type hiddenT struct{ a.T }
	return g.Keep(hiddenT{})
}

func Fixed() any { return q.Fixed{} }

type W struct{ sink func() }

func (w *W) Run() { w.sink() }

func NewW() *W { return &W{sink: sink.T12} }

type St struct {
	A a.I
	F func()
}

func Copy(dst, src *St) { *dst = *src }
