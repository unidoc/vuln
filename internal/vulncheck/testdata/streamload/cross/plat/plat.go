// Package plat calls a different function of package sink on each
// operating system and architecture.
package plat

type runner interface{ run() }

func Run() {
	var r runner = system{}
	r.run()
	arch()
}
