package a

import (
	"example.com/mixed/g"
	"example.com/mixed/gt"
	"example.com/mixed/k"
	"example.com/mixed/sink"
)

// Get gives its callers a type of g that they do not name.
func Get() g.R1[int] { return g.R1[int]{} }

func GetP() *g.R1[string] { return &g.R1[string]{} }

type Server interface{ Serve() }

func Serve(s Server) { s.Serve() }

func Anon() interface{ M() } { return struct{ k.T }{} }

func CallAll(fs ...func()) {
	for _, f := range fs {
		f()
	}
}

func CallAny(x any) { x.(func())() }

type U struct{}

func (U) m() { sink.S31() }

type Im interface{ m() }

func CallIm(i Im) { i.m() }

func CallFn(f gt.Fn[int]) { f(1) }

func CallGetter(i gt.Iface[func()]) { i.Get()() }

func CallPair(p gt.Pair[string, func()]) { p.V() }

func CallHolder(h gt.Holder[k.Iface]) { h.F().M() }

type S struct{ F func() }

func (s S) Call() { s.F() }

// BA is a generic alias.
type BA[T any] = g.R2[T]

var Stack g.Stack[k.Iface]

func PushImpl() { Stack.Push(stackImpl{}) }

type stackImpl struct{}

func (stackImpl) M() { sink.S41() }

func Chan() chan k.Iface {
	c := make(chan k.Iface, 1)
	c <- chanImpl{}
	return c
}

type chanImpl struct{}

func (chanImpl) M() { sink.S37() }

func CallT(f func(k.T)) { f(k.T{}) }
