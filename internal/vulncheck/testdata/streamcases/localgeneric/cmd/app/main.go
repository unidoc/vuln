package main

import (
	"example.com/p/g"
	"example.com/p/k"
	"example.com/p/sink"
)

type Z struct{}

func (Z) M() { sink.T02() }

type C1 struct{}

func (C1) M() { sink.T05() }

type C2 struct{}

func (C2) M() { sink.T06() }

type P1 struct{}

func (P1) M() { sink.T07() }

type P2 struct{}

func (P2) M() { sink.T08() }

func main() {
	k.Cross().M()
	g.Cross(Z{}).M()

	g.Iface(k.A{}, 1)
	g.Iface(k.B{}, "")

	g.Closure(C1{})().M()
	g.Closure(C2{})().M()

	g.Single(k.H{}, 1.5)

	g.Plain(1, P1{}).M()
	g.Plain("", P2{}).M()
}
