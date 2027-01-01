package main

import (
	"errors"
	"fmt"
	"iter"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"unsafe"

	"example.com/m/a"
	v2 "example.com/m/a.v2"
	"example.com/m/b"
	"example.com/m/g"
	"example.com/m/g2"
	"example.com/m/mid"
	_ "example.com/m/side"
	"example.com/m/sink"
)

type str struct{}

func (str) String() string { sink.T40(); return "" }

type myErr struct{}

func (myErr) Error() string { return "" }
func (myErr) Is(error) bool { sink.T41(); return false }
func (myErr) Unwrap() error { sink.T42(); return nil }

type byLen []string

func (x byLen) Len() int           { return len(x) }
func (x byLen) Less(i, j int) bool { sink.T43(); return false }
func (x byLen) Swap(i, j int)      {}

func seq() iter.Seq[a.I] {
	return func(yield func(a.I) bool) { yield(b.New()) }
}

type lay1 struct{ i a.I }
type lay2 struct{ i a.I }

func main() {
	b.New().M()
	b.NewP().M()

	var h a.Hello = b.Outer{}
	h.Hello()
	var ph a.PHello = b.POuter{Base: &a.Base{}}
	ph.PHello()
	var ph2 a.PHello = &b.Outer{}
	ph2.PHello()

	(<-a.Ch).M()
	a.Global.M()

	var c a.Config
	b.Fill(&c)
	mid.Run(&c)

	a.Handlers["x"]()

	a.CallU(b.S{})
	a.ApplyI(b.W{I: b.New()})

	func() {
		defer func() {
			if r := recover(); r != nil {
				r.(a.I).M()
			}
		}()
		b.Panics()
	}()

	g.Box[b.R]{}.Call()
	g.Map([]int{1}, func(int) string { sink.T44(); return "" })
	g.CallAll([]b.R2{{}})
	g.Chain(b.R3{})
	g.Lazy(b.R4{})()
	mid.Emb().(interface{ Call() }).Call()
	g.Local(b.R{})
	g.NonGeneric()
	g2.Opt[func()]{V: sink.T45, Ok: true}.Do(func(f func()) { f() })
	bx := &g.Box[a.I]{V: b.New()}
	get := bx.Get
	get().M()

	if i, err := b.Two(); err == nil {
		i.M()
	}
	if m2, ok := b.LocalType().(interface{ M2() }); ok {
		m2.M2()
	}
	b.LocalType2().M()
	b.Anon().F()

	a.UseV2()
	v2.Parse()

	b.NewGetter().Get().M()
	var p a.I
	b.SetIt(&p)
	p.M()
	b.List().Next.Val.M()

	var hf a.I = a.HandlerFunc(sink.T46)
	hf.M()
	a.HandlerFunc(b.MyHandler(sink.T47)).M()
	var al a.I = b.Alias{}
	al.M()

	b.Closure()()
	b.FnVar()
	a.Apply(b.Bound())
	a.Apply(b.IBound())
	me := a.I.M
	me(b.R7{})
	me2 := b.R7.M2
	me2(b.R7{})

	b.Slice()[0].M()
	b.Arr()[0].M()
	for k, v := range b.MapI() {
		k.M()
		v.M()
	}
	(<-b.FnCh())()
	(*b.FnPtr())()
	(*b.PP()).M()
	var pi a.I = *b.PP()
	pi.M()

	a.Hook()

	fmt.Println(str{})
	errors.Is(myErr{}, nil)
	sort.Sort(byLen{})
	sort.Slice([]int{}, func(i, j int) bool { sink.T48(); return false })
	slices.SortFunc([]int{}, func(x, y int) int { sink.T49(); return 0 })
	var once sync.Once
	once.Do(sink.T50)
	sync.OnceFunc(sink.T51)()
	var ap atomic.Pointer[a.Config]
	ap.Store(&a.Config{F: sink.T52})
	ap.Load().F()
	var av atomic.Value
	av.Store(a.I(b.R{}))
	av.Load().(a.I).M()

	for i := range seq() {
		i.M()
	}
	for f := range slices.Values([]func(){sink.T53}) {
		f()
	}

	l1 := &lay1{i: b.R{}}
	l2 := (*lay2)(unsafe.Pointer(l1))
	l2.i.M()

	a.Variadic(b.R2{}, b.R3{})
	defer b.New().M()
	go a.ApplyI(b.NewP())
	go func(f func()) { f() }(sink.T54)

	mid.Holder().Item.M()
	mid.Registry = append(mid.Registry, func(i a.I) { sink.T55(); i.M() })
	mid.Each(b.R4{})
	mid.Src().Next().M()

	switch x := any(b.R5{}).(type) {
	case a.I:
		x.M()
	case fmt.Stringer:
		_ = x.String()
	}
	select {
	case v := <-a.Ch:
		v.M()
	default:
	}
}
