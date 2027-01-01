// Package q declares generic types whose methods are all promoted, and no generic function.
package q

import (
	"example.com/o/a"
	"example.com/o/g"
)

type MyList[T any] struct{ g.List[T] }

type MyEmb[T interface{ M() }] struct{ g.Emb[T] }

type Fixed struct{ g.Emb[a.T] }

type WithAlias struct{ a.E }
