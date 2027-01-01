package a

import "example.com/m/sink"

type I interface{ M() }

// U has an unexported method: only types that embed a type of this package implement it.
type U interface{ m() }

type T struct{}

func (T) m() { sink.T10() }

func CallU(u U) { u.m() }

type Base struct{}

func (Base) Hello()   { sink.T03() }
func (*Base) PHello() { sink.T04() }

type Hello interface{ Hello() }
type PHello interface{ PHello() }

type HandlerFunc func()

func (f HandlerFunc) M() { f() }

type Config struct {
	F func()
	I I
}

var Handlers = map[string]func(){}
var Ch = make(chan I, 1)
var Global I
var Hook func()

func Apply(f func()) { f() }
func ApplyI(i I)     { i.M() }

func Variadic(xs ...I) {
	for _, x := range xs {
		x.M()
	}
}

type v2 struct{}

func (v2) Parse() { sink.T22() }

func UseV2() { v2{}.Parse() }

type Getter[T any] interface{ Get() T }

type Pair[T any] struct{ First T }

func Set(p *I, v I) { *p = v }

type Node struct {
	Next *Node
	Val  I
}
