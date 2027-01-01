package main

import (
	"cmp"
	"context"
	"iter"
	"maps"
	"slices"
	"sync"
	"time"
	"unsafe"

	"example.com/o/a"
	"example.com/o/k"
	"example.com/o/q"
	"example.com/o/sink"
)

type Z struct{}

func (Z) M() { sink.T20() }

type Z2 struct{}

func (Z2) M() { sink.T21() }
func (Z2) N() { sink.T22() }

type key struct{ n int }

func main() {
	var ml q.MyList[func()]
	ml.Add(sink.T23)
	ml.Do(func(f func()) { f() })
	var me a.I = q.MyEmb[Z]{}
	me.M()
	k.Fixed().(a.I).M()
	var wa a.I = q.WithAlias{}
	wa.M()

	x, y := k.Wrapped()
	x.M()
	y.M()
	k.Local().(a.J).N()

	s := a.NewSealed()
	s.M()
	a.Open(s)
	var j a.J = a.Holder{J: Z2{}}
	var i a.I = j
	i.M()
	if n, ok := i.(interface{ N() }); ok {
		n.N()
	}

	a.Nested()
	a.Table["a"][1][0]()
	for _, f := range a.Funcs {
		f()
	}

	w := k.NewW()
	run := w.Run
	go run()
	defer w.Run()

	src := &k.St{A: Z{}, F: sink.T24}
	var dst k.St
	k.Copy(&dst, src)
	dst.A.M()
	dst.F()

	f := sink.T25
	g := *(*func())(unsafe.Pointer(&f))
	g()

	m := map[key]func(){{1}: sink.T26}
	if v, ok := m[key{1}]; ok {
		v()
	}
	ch := make(chan a.I, 1)
	select {
	case ch <- Z{}:
	default:
	}
	if v, ok := <-ch; ok {
		v.M()
	}

	var sm sync.Map
	sm.Store(1, a.I(Z2{}))
	sm.Range(func(_, v any) bool { v.(a.I).M(); return true })
	for _, fn := range slices.Collect(maps.Values(map[int]func(){1: sink.T27})) {
		fn()
	}
	next, stop := iter.Pull(func(yield func(func()) bool) { yield(sink.T28) })
	if fn, ok := next(); ok {
		fn()
	}
	stop()
	slices.SortFunc([]a.I{Z{}}, func(p, q a.I) int { p.M(); return cmp.Compare(0, 0) })
	context.AfterFunc(context.Background(), sink.T29)
	time.AfterFunc(0, sink.T30)
	pool := sync.Pool{New: func() any { sink.T31(); return nil }}
	pool.Get()

	var cur a.I = Z{}
	for n := 0; n < 3; n++ {
		if n == 1 {
			cur = Z2{}
		}
	}
	cur.M()
}
