// Package dep is a dependency that the modules of these tests replace
// with this directory, vendor, or use in a workspace.
package dep

import "example.com/lddep/sink"

type Handler interface{ Handle() }

type Loud struct{}

func (Loud) Handle() { sink.ViaInterface() }

type Quiet struct{}

func (Quiet) Handle() { sink.NotCalled() }

func Do(h Handler) {
	sink.Direct()
	h.Handle()
}
