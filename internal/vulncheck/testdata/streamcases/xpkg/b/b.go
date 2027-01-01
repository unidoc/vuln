package b

import (
	"example.com/m/a"
	"example.com/m/g"
	"example.com/m/sink"
)

type impl struct{}

func (impl) M() { sink.T01() }

func New() a.I { return impl{} }

type pimpl struct{ n int }

func (p *pimpl) M() { sink.T02() }

func NewP() a.I { return &pimpl{} }

type Outer struct{ a.Base }

type POuter struct{ *a.Base }

type S struct{ a.T }

type W struct{ a.I }

type cfgImpl struct{}

func (cfgImpl) M() { sink.T08() }

func Fill(c *a.Config) {
	c.F = sink.T07
	c.I = cfgImpl{}
}

type chImpl struct{}

func (chImpl) M() { sink.T05() }

type glImpl struct{}

func (glImpl) M() { sink.T06() }

func init() {
	a.Handlers["x"] = sink.T09
	a.Ch <- chImpl{}
	a.Global = glImpl{}
}

type PanicVal struct{}

func (PanicVal) M() { sink.T11() }

func Panics() { panic(PanicVal{}) }

type R struct{}

func (R) M() { sink.T12() }

type R2 struct{}

func (R2) M() { sink.T13() }

type R3 struct{}

func (R3) M() { sink.T14() }

type R4 struct{}

func (R4) M() { sink.T15() }

type R5 struct{}

func (R5) M() { sink.T16() }

// Emb embeds an instance of a generic type of a package the importer does not name.
type Emb struct{ g.Box[R5] }

type R6 struct{}

func (R6) M() { sink.T17() }

func Two() (a.I, error) { return R6{}, nil }

type R7 struct{}

func (R7) M()  { sink.T18() }
func (R7) M2() { sink.T19() }

type R8 struct{}

func (*R8) M() { sink.T20() }

func LocalType() a.I {
	type local struct{ R7 }
	return local{}
}

func LocalType2() a.I {
	type local struct{ *R8 }
	return local{&R8{}}
}

func Anon() struct{ F func() } {
	return struct{ F func() }{sink.T21}
}

type getter struct{}

func (getter) Get() a.I { return R9{} }

type R9 struct{}

func (R9) M() { sink.T24() }

func NewGetter() a.Getter[a.I] { return getter{} }

type R10 struct{}

func (R10) M() { sink.T25() }

func SetIt(p *a.I) { a.Set(p, R10{}) }

type R11 struct{}

func (R11) M() { sink.T26() }

func List() *a.Node { return &a.Node{Next: &a.Node{Val: R11{}}} }

type MyHandler a.HandlerFunc

type Alias = R12

type R12 struct{}

func (R12) M() { sink.T27() }

func Closure() func() {
	var i a.I = R13{}
	return func() { i.M() }
}

type R13 struct{}

func (R13) M() { sink.T28() }

var FnVar = func() { sink.T29() }

type R14 struct{}

func (R14) M() { sink.T30() }

func Bound() func() { return R14{}.M }

func IBound() func() {
	var i a.I = R15{}
	return i.M
}

type R15 struct{}

func (R15) M() { sink.T31() }

type R16 struct{}

func (R16) M() { sink.T32() }

type R17 struct{}

func (R17) M() { sink.T33() }

func Slice() []a.I      { return []a.I{R16{}} }
func Arr() [1]a.I       { return [1]a.I{R17{}} }
func MapI() map[a.I]a.I { return map[a.I]a.I{R18{}: R19{}} }
func FnCh() chan func() { c := make(chan func(), 1); c <- sink.T36; return c }
func FnPtr() *func()    { f := sink.T37; return &f }
func PP() **pimpl2      { p := &pimpl2{}; return &p }

type R18 struct{}

func (R18) M() { sink.T34() }

type R19 struct{}

func (R19) M() { sink.T35() }

type pimpl2 struct{}

func (*pimpl2) M() { sink.T38() }
