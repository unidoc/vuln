package a

import "example.com/n/sink"

type I interface{ M() }

type T2 struct{}

func (T2) M() { sink.T01() }

func AnonEmb() struct{ T2 } { return struct{ T2 }{} }

type priv struct{}

func (priv) M() { sink.T02() }

// AnonPriv returns an unnamed struct with an unexported field and an embedded unexported type.
func AnonPriv() struct {
	priv
	n int
} {
	return struct {
		priv
		n int
	}{}
}

type Tagged struct {
	F func() `json:"f"`
}

type Same struct{ F func() }

type Wide interface {
	I
	hidden()
}

type wide struct{}

func (wide) M()      { sink.T03() }
func (wide) hidden() { sink.T04() }

func NewWide() Wide { return wide{} }

func CallHidden(w Wide) { w.hidden() }

type FP **func()

type Visitor interface{ Visit(n int) Visitor }

type Rec struct{ Self func() *Rec }

type Str string

func (Str) M() { sink.T05() }

type Fn func() I

func (f Fn) M() { f().M() }

type Num int

func (n *Num) M() { sink.T06() }

var Default I = new(Num)

type Stack []I

func (s Stack) M() {
	for _, x := range s {
		x.M()
	}
}

type Reg map[string]I

func (r Reg) M() { r["x"].M() }

type Chan chan I

func (c Chan) M() { (<-c).M() }
