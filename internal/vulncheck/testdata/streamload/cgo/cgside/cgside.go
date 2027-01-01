// Package cgside is a driver whose only file uses cgo, as
// github.com/mattn/go-sqlite3's main file does. Programs import it for
// its initialization only.
package cgside

/*
static int twice(int x) { return 2 * x; }
*/
import "C"

import (
	"encoding/hex"

	"example.com/cgoinit/reg"
	"example.com/cgoinit/sink"
)

type driver struct{}

func (driver) Open() {
	_ = C.twice(1)
	sink.ViaInterface()
	_ = hex.EncodeToString(nil) // a function of the standard library, for scans with a database
}

func init() {
	sink.ViaInit()
	reg.Register(driver{})
}
