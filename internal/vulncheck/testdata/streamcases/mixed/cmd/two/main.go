// Command two holds values of types of package g, which it neither
// imports nor names: the streaming route builds it a second time, with g
// from source.
package main

import "example.com/mixed/a"

type runner interface{ Run() }

func main() {
	var r runner = a.Get()
	r.Run()
	var x any = a.GetP()
	x.(interface{ PRun() }).PRun()
}
