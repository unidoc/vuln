package plat

import (
	"unsafe"

	"example.com/ldcross/sink"
)

// An array type that exists only where a pointer has four bytes: with the
// sizes of another architecture this file does not type-check.
var pad [4 - unsafe.Sizeof(uintptr(0))]byte

func arch() {
	_ = pad
	sink.Arch386()
}
