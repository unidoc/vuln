package sink

var n int

func Direct()       { n++ }
func ViaInterface() { n++ }
func NotCalled()    { n++ }
