package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"text/template"

	"example.com/n/a"
	"example.com/n/g"
	"example.com/n/h"
	"example.com/n/sink"
)

type handler struct{}

func (handler) ServeHTTP(w http.ResponseWriter, r *http.Request) { sink.T40() }

type msg struct{ A int }

func (msg) MarshalJSON() ([]byte, error) { sink.T41(); return nil, nil }
func (*msg) UnmarshalJSON([]byte) error  { sink.T42(); return nil }

type rt struct{}

func (rt) RoundTrip(*http.Request) (*http.Response, error) { sink.T43(); return nil, nil }

type scanner struct{}

func (*scanner) Scan(any) error { sink.T44(); return nil }

type tdata struct{}

func (tdata) Name() string { sink.T45(); return "" }

func main() {
	http.Handle("/", handler{})
	http.HandleFunc("/f", func(w http.ResponseWriter, r *http.Request) { sink.T46() })
	mux := http.NewServeMux()
	mux.Handle("/x", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sink.T47() }))
	go http.ListenAndServe(":0", mux)
	c := &http.Client{Transport: rt{}}
	c.Get("http://x")

	json.Marshal(msg{})
	json.Unmarshal(nil, &msg{})
	json.NewDecoder(strings.NewReader("")).Decode(&msg{})

	db, _ := sql.Open("x", "")
	db.QueryRow("").Scan(&scanner{})

	template.Must(template.New("").Funcs(template.FuncMap{"f": func() string { sink.T48(); return "" }}).Parse("{{.Name}}")).Execute(os.Stdout, tdata{})

	// The same instances as cmd/one makes.
	g.Twice(h.X{})()
	l := h.List()
	l.Add(a.Str(""))
	g.Switch(h.X{})
}
