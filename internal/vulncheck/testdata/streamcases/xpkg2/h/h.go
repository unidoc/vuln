// Package h uses the same instances as the main packages do, and passes them on.
package h

import (
	"example.com/n/a"
	"example.com/n/g"
	"example.com/n/sink"
)

type X struct{}

func (X) M() { sink.T10() }

type Y struct{}

func (Y) M() { sink.T11() }

func List() *g.List[a.I] {
	l := &g.List[a.I]{}
	l.OnAdd(func(i a.I) { i.M() })
	return l
}

func Twice() func() { return g.Twice(X{}) }

type Svc struct {
	L   g.Alias[func()]
	Emb g.Embeds[Y]
}

func NewSvc() *Svc {
	s := &Svc{}
	s.L.Add(sink.T12)
	return s
}

type conv struct{ F func() }

func Conv(s a.Same) func() { return conv(s).F }

func Unnamed(s a.Same) struct{ F func() } { return s }

type Z struct{}

func (Z) M() { sink.T13() }

type ZZ struct{}

func (*ZZ) M() { sink.T14() }

type V struct{ depth int }

func (v V) Visit(n int) a.Visitor {
	sink.T15()
	if n == 0 {
		return nil
	}
	return V{v.depth + 1}
}
