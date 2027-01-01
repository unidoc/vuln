// Package u is dot-imported and has blank parameters.
package u

import "example.com/n/sink"

type Cb func(_ int, _ func())

func Each(_ int, f func()) { f() }

func Named() (f func(), err error) {
	f = sink.T16
	return
}

func Deferred() (f func()) {
	defer func() { f = sink.T17 }()
	return nil
}

func Multi() (func(), func(), int) { return sink.T18, sink.T19, 0 }
