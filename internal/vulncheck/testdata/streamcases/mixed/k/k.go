package k

import "example.com/mixed/sink"

func Do() { sink.S05() }

type hidden struct{}

func (hidden) M() { sink.S06() }

// Pub is an exported name of an unexported type.
type Pub = hidden

func New() Pub { return hidden{} }

type T struct{}

func (T) M()     { sink.S11() }
func (T) M1()    { sink.S12() }
func (*T) PM()   { sink.S13() }
func (T) M3()    { sink.S14() }
func (T) M4()    { sink.S15() }
func (T) M2()    { sink.S61() }
func (T) Run()   { sink.S62() }
func (*T) Run2() { sink.S63() }

type HF func()

func (f HF) Serve() { f() }

type Iface interface{ M() }

type Impl struct{}

func (Impl) M() { sink.S29() }

type T1 struct{}

func (T1) m() { sink.S30() }

type Im interface{ m() }

func CallIm(i Im) { i.m() }

type Getter struct{}

func (Getter) Get() (func(), error) { return func() { sink.S32() }, nil }

var Handler func()

func RunHandler() { Handler() }

var reg = map[string]Iface{}

func Register(name string, i Iface) { reg[name] = i }

func RunAll() {
	for _, i := range reg {
		i.M()
	}
}

type Cfg struct{ F func() }

func (c Cfg) Run() { c.F() }

func Fill(p *Iface) { *p = fillImpl{} }

type fillImpl struct{}

func (fillImpl) M() { sink.S40() }

type FuncGetter struct{}

func (FuncGetter) Get() func() { return func() { sink.S47() } }

// Each is an iterator.
func Each(yield func(func()) bool) {
	if !yield(func() { sink.S09() }) {
		return
	}
}

type Coll struct{}

func (Coll) All(yield func(Iface) bool) { yield(collImpl{}) }

type collImpl struct{}

func (collImpl) M() { sink.S64() }
