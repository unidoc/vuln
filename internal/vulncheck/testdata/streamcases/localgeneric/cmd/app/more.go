package main

import (
	"example.com/p/g"
	"example.com/p/sink"
)

type R1 struct{}

func (R1) M() { sink.T10() }

type R2 struct{}

func (R2) M() { sink.T11() }

type A1 struct{}

func (A1) M() { sink.T12() }

type A2 struct{}

func (A2) M() { sink.T13() }

type G1 struct{}

func (G1) M() { sink.T14() }

type G2 struct{}

func (G2) M() { sink.T15() }

type H1 struct{}

func (H1) M() { sink.T16() }

type H2 struct{}

func (H2) M() { sink.T17() }

type Q struct{}

func (Q) Put(int)     { sink.T20() }
func (Q) Put2(string) {}

func init() {
	g.Rec(R1{}).M()
	g.Rec(R2{}).M()

	g.Arg(A1{}).M()
	g.Arg(A2{}).M()

	g.LocalGen(G1{}).M()
	g.LocalGen(G2{}).M()

	g.Holder[H1]{}.Wrap().M()
	g.Holder[H2]{}.Wrap().M()

	g.Local()

	g.IfaceIn(Q{}, 1)()
	g.IfaceIn(Q{}, "")()
}
