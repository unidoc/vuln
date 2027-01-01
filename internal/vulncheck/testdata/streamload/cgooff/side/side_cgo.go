// Package side has one file for builds with cgo and one for builds
// without.
package side

/*
static int twice(int x) { return 2 * x; }
*/
import "C"

import "example.com/ldcgo/sink"

func Run() {
	_ = C.twice(1)
	sink.WithCgo()
}
