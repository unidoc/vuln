package main

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.com/mixed/a"
	"example.com/mixed/g"
	"example.com/mixed/gt"
	"example.com/mixed/h"
	"example.com/mixed/k"
	_ "example.com/mixed/side"
	"example.com/mixed/sink"
)

type runner interface{ Run() }

type mer interface{ M() }

type str struct{}

func (str) String() string { sink.S24(); return "" }

type myErr struct{}

func (myErr) Error() string { return "" }
func (myErr) Is(error) bool { sink.S25(); return true }
func (myErr) Unwrap() error { sink.S71(); return nil }

type byX []int

func (b byX) Len() int           { return len(b) }
func (b byX) Less(i, j int) bool { sink.S27(); return b[i] < b[j] }
func (b byX) Swap(i, j int)      { b[i], b[j] = b[j], b[i] }

type wr struct{}

func (wr) Write(p []byte) (int, error) { sink.S28(); return len(p), nil }

type W struct{ k.Iface }

type E struct{ *g.R2[int] }

type atomT struct{}

func (*atomT) Run() { sink.S21() }

func main() {
	// a type of a package this one does not name.
	var r runner = a.Get()
	r.Run()
	var pr interface{ PRun() } = a.GetP()
	pr.PRun()

	g.CallHook()
	g.CallM(g.Plain{})
	h.Wrap(1)

	// alias of an unexported type.
	var m mer = k.New()
	m.M()

	// generic method.
	g.Plain{}.GM(1, func(int) { sink.S07() })

	// range over functions.
	for f := range g.Seq(func() { sink.S08() }) {
		f()
	}
	for f := range k.Each {
		f()
	}
	for i := range (k.Coll{}).All {
		i.M()
	}

	// named function type with a method.
	a.Serve(k.HF(func() { sink.S10() }))

	// one unnamed struct type in two packages.
	a.Anon().M()
	var m2 mer = struct{ k.T }{}
	m2.M()

	// thunks and bound methods.
	var t k.T
	var i4 interface{ M4() } = t
	th := k.T.M1
	a.CallAll(func() { th(t) }, func() { (*k.T).PM(&t) }, t.M3, i4.M4)
	a.CallT(k.T.M2)
	pm := (*k.T).PM
	pm(&t)

	var x any = func() { sink.S16() }
	a.CallAny(x)

	// the standard library calls back.
	xs := []int{2, 1}
	sort.Slice(xs, func(i, j int) bool { sink.S17(); return xs[i] < xs[j] })
	var once sync.Once
	once.Do(func() { sink.S18() })
	slices.SortFunc(xs, func(a, b int) int { sink.S19(); return a - b })
	_ = strings.Map(func(r rune) rune { sink.S20(); return r }, "x")
	var ap atomic.Pointer[atomT]
	ap.Store(&atomT{})
	ap.Load().Run()
	pool := sync.Pool{New: func() any { sink.S22(); return nil }}
	pool.Get()
	time.AfterFunc(0, func() { sink.S23() })
	fmt.Println(str{})
	_ = errors.Is(myErr{}, io.EOF)
	sort.Sort(byX(xs))
	io.WriteString(wr{}, "x")
	for _, f := range slices.Collect(maps.Values(map[int]func(){1: func() { sink.S72() }})) {
		f()
	}
	var av atomic.Value
	av.Store(func() { sink.S73() })
	av.Load().(func())()

	// an embedded interface.
	var w mer = W{k.Impl{}}
	w.M()

	// unexported methods of one name.
	both := struct {
		k.T1
		a.U
	}{}
	k.CallIm(both)
	a.CallIm(both)

	var gg interface{ Get() (func(), error) } = k.Getter{}
	f, _ := gg.Get()
	f()

	var d mer = dImpl{}
	defer d.M()
	done := make(chan bool)
	go func() { sink.S34(); done <- true }()
	<-done

	k.Handler = func() { sink.S35() }
	k.RunHandler()
	k.Register("main", regImpl{})
	k.RunAll()
	(<-a.Chan()).M()
	fs := []func(){func() { sink.S38() }}
	a.CallAll(fs...)
	k.Cfg{F: func() { sink.S39() }}.Run()
	var fi k.Iface
	k.Fill(&fi)
	fi.M()

	a.PushImpl()
	a.Stack.Pop().M()
	for _, f := range g.Map([]int{1}, func(int) func() { return func() { sink.S42() } }) {
		f()
	}
	ap2 := g.Apply[int]
	ap2(1, func(int) { sink.S43() })
	type L struct{ k.T }
	g.CallM(L{})
	g.Apply(func() { sink.S45() }, func(f func()) { f() })
	g.Apply[mer](lImpl{}, func(m mer) { m.M() })

	a.CallFn(func(int) { sink.S46() })
	a.CallGetter(k.FuncGetter{})
	a.CallPair(gt.Pair[string, func()]{V: func() { sink.S48() }})
	a.CallHolder(gt.Holder[k.Iface]{F: func() k.Iface { return holderImpl{} }})

	var y any = swImpl{}
	switch v := y.(type) {
	case mer:
		v.M()
	}

	g.Later(1, func(int) { sink.S52() })()
	tree := &g.Tree[func()]{V: func() { sink.S53() }}
	tree.Walk(func(f func()) { f() })

	a.S(struct{ F func() }{func() { sink.S55() }}).Call()

	var er runner = E{&g.R2[int]{}}
	er.Run()
	var br runner = a.BA[string]{}
	_ = br

	// generic methods of generic types
	g.GB[int]{}.Conv(func(int) func() { return func() { sink.S76() } })()
	g.GB[string]{}.Conv(func(string) int { sink.S77(); return 0 })
	gm := g.Plain{}.GM[string]
	gm("", func(string) { sink.S78() })
	g.GB[int]{}.CallBoxed(gbImpl{})
	g.GB[string]{}.CallBoxed(&gbImpl2{})

	// more of g
	h.Runner("x").Run()
	h.Deep(1)
	g.MakeRunner(1.5).Run()
	g.ViaHelper(1)
	g.NewHidden().Run()
	g.RunIt(k.T{})
	g.Register(regRun{})
	g.RunRegistered()
	(*k.T).Run2(&t)
}

type dImpl struct{}

func (dImpl) M() { sink.S33() }

type regImpl struct{}

func (regImpl) M() { sink.S36() }

type lImpl struct{}

func (lImpl) M() { sink.S44() }

type holderImpl struct{}

func (holderImpl) M() { sink.S74() }

type swImpl struct{}

func (swImpl) M() { sink.S51() }

type regRun struct{}

func (regRun) Run() { sink.S75() }

type gbImpl struct{}

func (gbImpl) M() { sink.S79() }

type gbImpl2 struct{}

func (*gbImpl2) M() { sink.S80() }
