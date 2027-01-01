//go:build !386

package plat

import "example.com/ldcross/sink"

func arch() { sink.ArchOther() }
