package side

import (
	"example.com/m/a"
	"example.com/m/sink"
)

func init() { a.Hook = func() { sink.T39() } }
