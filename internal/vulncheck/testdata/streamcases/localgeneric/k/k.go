package k

import (
	"example.com/p/g"
	"example.com/p/sink"
)

type X struct{}

func (X) M() { sink.T01() }

func Cross() interface{ M() } { return g.Cross(X{}) }

type A struct{}

func (A) Take(int) { sink.T03() }

type B struct{}

func (B) Take(string) { sink.T04() }

type H struct{}

func (H) Handle(float64) { sink.T09() }
