package main

import (
	"example.com/n/a"
	"example.com/n/g"
	"example.com/n/h"
	"example.com/n/sink"
	. "example.com/n/u"
)

type local struct{}

func (local) M() { sink.T20() }

type P struct{}

func (*P) M() { sink.T21() }

func init() { sink.T22() }

var early = func() a.I { return a.Str("") }()

func main() {
	var i a.I = a.AnonEmb()
	i.M()
	var j a.I = a.AnonPriv()
	j.M()

	t := a.Tagged{F: sink.T23}
	t.F()
	h.Conv(a.Same{F: sink.T24})()
	h.Unnamed(a.Same{F: sink.T25}).F()

	w := a.NewWide()
	w.M()
	a.CallHidden(w)

	f := sink.T26
	pf := &f
	var fp a.FP = &pf
	(**fp)()

	var v a.Visitor = h.V{}
	v.Visit(1).Visit(0)

	r := &a.Rec{}
	r.Self = func() *a.Rec { sink.T27(); return r }
	r.Self().Self()

	early.M()
	a.Fn(func() a.I { return local{} }).M()
	var fi a.I = a.Fn(func() a.I { return h.Z{} })
	fi.M()
	a.Default.M()
	var st a.I = a.Stack{h.X{}}
	st.M()
	var rg a.I = a.Reg{"x": h.Y{}}
	rg.M()
	ch := make(a.Chan, 1)
	ch <- &h.ZZ{}
	var ci a.I = ch
	ci.M()

	l := h.List()
	l.Add(local{})
	l.Each(func(i a.I) { sink.T28(); i.M() })
	for x := range l.All() {
		defer x.M()
	}
	h.Twice()()
	g.Twice(h.X{})()
	s := h.NewSvc()
	s.L.Each(func(f func()) { f() })
	var e a.I = s.Emb
	e.M()

	g.Run(sink.T29)
	type myFn func()
	g.Run(myFn(sink.T30))
	c := make(chan func(), 1)
	g.Send(c, sink.T31)
	g.Recv(c)()
	(*g.Ptr(sink.T32))()
	(*g.Ptr[a.I](local{})).M()
	g.Switch(h.X{})
	g.Switch(sink.T33)
	g.Default[P]()
	g.Conv(a.Str("")).(a.I).M()
	g.UsesPkg(0)
	inst := g.Run[func()]
	inst(sink.T34)
	me := (*g.List[a.I]).Add
	me(l, h.Y{})
	tr := &g.Tree[func()]{V: sink.T35, L: &g.Tree[func()]{V: sink.T36}}
	tr.Walk(func(f func()) { f() })
	g.Pair[string, a.I]{Val: h.Z{}}.Apply(func(_ string, i a.I) { i.M() })

	Each(0, sink.T37)
	var cb Cb = Each
	cb(0, sink.T38)
	if nf, err := Named(); err == nil {
		nf()
	}
	Deferred()()
	m1, m2, _ := Multi()
	m1()
	m2()

	var x a.I = local{}
	capt := &x
	func() { (*capt).M() }()
	var arr [2]a.I
	arr[1] = &P{}
	sl := arr[:]
	sl[1].M()
	pa := (*[2]a.I)(sl)
	pa[0] = h.X{}
	pa[0].M()
}
