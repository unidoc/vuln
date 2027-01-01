//go:build !windows

package plat

import "example.com/ldcross/sink"

type system struct{}

func (system) run() { sink.Other() }
