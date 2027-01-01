// Package side is imported for its initialization only.
package side

import (
	"example.com/mixed/k"
	"example.com/mixed/sink"
)

type sideImpl struct{}

func (sideImpl) M() { sink.S49() }

func init() {
	k.Register("side", sideImpl{})
	sink.S50()
}

var _ = func() int { sink.S65(); return 0 }()
