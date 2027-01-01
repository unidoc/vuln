//go:build !cgo

package side

import "example.com/ldcgo/sink"

func Run() { sink.WithoutCgo() }
