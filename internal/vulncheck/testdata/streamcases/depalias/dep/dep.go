// Package dep declares nothing generic: the streaming route knows it by its
// types alone when it reads the library.
package dep

import "example.com/dep/sink"

type Value string

func (Value) M()          { sink.Value() }
func (v *Value) P()       { sink.ValuePointer() }
func (Value) unexported() { sink.Unexported() }

type Pointer struct{ n int }

func (*Pointer) M() { sink.Pointer() }

type inner struct{}

func (inner) M() { sink.Promoted() }

type Outer struct{ inner }

// NotNamed has a method no exported name of the library leads to.
type NotNamed struct{}

func (NotNamed) M() { sink.NotNamed() }
