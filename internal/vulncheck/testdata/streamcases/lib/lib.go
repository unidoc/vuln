package lib

import (
	"example.com/l/dep"
	"example.com/l/gen"
	"example.com/l/sink"
)

// Alias makes the methods of another package's type entry points.
type Alias = dep.T

type Emb struct{ dep.Base }

type server struct{ i dep.I }

func New() *server { return &server{i: dep.New()} }

// Handle is an exported method of an unexported type.
func (s *server) Handle() { s.i.M() }

func (s *server) Register() { dep.Hook = func() { sink.T05() } }

func Run() { dep.Hook() }

// Generic is a generic entry point.
func Generic[T dep.I](x T) { x.M() }

func UseGen() {
	gen.Do(mine{})
	gen.Set[*Exp]{}.Each(func(e *Exp) { e.F() })
}

type mine struct{}

func (mine) M() { sink.T06() }

type Exp struct{ F func() }

func (e Exp) Call() { e.F() }

func Make() Exp { return Exp{F: sink.T07} }

type unexp struct{}

func (unexp) Visible() { sink.T08() }

func (unexp) M() { sink.T09() }

var V = unexp{}

func Param(i dep.I) { i.M() }

func FuncParam(f func()) { f() }

func helper() { sink.T10() }

var _ = helper

type Iface interface{ Do() }

func CallIface(i Iface) { i.Do() }

type doer struct{}

func (doer) Do() { sink.T11() }
