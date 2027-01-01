// Package reg is a registry of drivers, as database/sql is.
package reg

type Driver interface{ Open() }

var drivers []Driver

func Register(d Driver) { drivers = append(drivers, d) }

func OpenAll() {
	for _, d := range drivers {
		d.Open()
	}
}
