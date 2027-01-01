// Package mid passes values on without naming their packages.
package mid

import (
	"example.com/m/a"
	"example.com/m/b"
	"example.com/m/gt"
)

func Emb() any { return b.Emb{} }

func Run(c *a.Config) {
	c.F()
	c.I.M()
}

func Holder() gt.Holder[a.I] { return gt.Holder[a.I]{Item: b.New()} }

var Registry []gt.Fn[a.I]

func Each(i a.I) {
	for _, f := range Registry {
		f(i)
	}
}

type src struct{}

func (src) Next() a.I { return b.NewP() }

func Src() gt.Src[a.I] { return src{} }
