// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"bufio"
	"context"
	"encoding/gob"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"hash/maphash"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"time"

	"golang.org/x/tools/go/gcexportdata"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

// streamScan type-checks and builds SSA for one package at a time, in
// dependency order, and writes each package's facts to disk.
//
// A package sees its imports through export data that the scan itself
// wrote when it type-checked them, so no package's syntax, types.Info or
// SSA outlives its own turn. The exception is a package that declares
// generic functions: SSA builds the body of an instance from the generic
// function's syntax, in the program that needs the instance, so such a
// package stays in memory from source, cut down to its generic functions.
type streamScan struct {
	dir      string
	goMinor  int // the X of the go command's version 1.X, 0 if not known
	fset     *token.FileSet
	sizes    types.Sizes
	imports  map[string]*types.Package // by package path: from export data, or pinned from source
	complete map[string]bool
	pinned   map[*types.Package]*pinnedPkg
	exports  map[string]string // package path to export data file
	top      map[string]bool
	seed     maphash.Seed
	emitted  map[[2]uint64]struct{} // carried functions already written
	files    []string               // fact files

	stats streamStats
	log   func(format string, args ...any)
	heap  func() uint64 // heap in use, when logging
}

type streamStats struct {
	Packages, Pinned, Funcs, SkippedFuncs, Retries int
	FactBytes, ExportBytes                         int64
	MaxHeap                                        uint64 // largest heap in use after a package's build, when measured
	MaxHeapPkg                                     string
	Check, Build, Emit, Write, Export              time.Duration
}

type pinnedPkg struct {
	types *types.Package
	files []*ast.File
	info  *types.Info
	refs  []*types.Package // packages its code refers to
}

func newStreamScan(dir string, graph *PackageGraph) (*streamScan, error) {
	for _, d := range []string{"facts", "export"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			return nil, err
		}
	}
	s := &streamScan{
		dir:      dir,
		goMinor:  graph.goMinor,
		fset:     token.NewFileSet(),
		imports:  map[string]*types.Package{"unsafe": types.Unsafe},
		complete: map[string]bool{"unsafe": true},
		pinned:   make(map[*types.Package]*pinnedPkg),
		exports:  make(map[string]string),
		top:      make(map[string]bool),
		seed:     maphash.MakeSeed(),
		emitted:  make(map[[2]uint64]struct{}),
		log:      func(string, ...any) {},
	}
	for _, p := range graph.TopPkgs() {
		s.top[p.PkgPath] = true
		// The sizes of the target, as the in-memory routes use: one
		// value for all packages of a load, nil if the go command does
		// not know the target's.
		if s.sizes == nil {
			s.sizes = p.TypesSizes
		}
	}
	return s, nil
}

// run processes the packages top depends on, dependencies first.
func (s *streamScan) run(ctx context.Context, top []*packages.Package) error {
	seen := make(map[*packages.Package]bool)
	var order []*packages.Package
	var visit func(p *packages.Package)
	visit = func(p *packages.Package) {
		if seen[p] {
			return
		}
		seen[p] = true
		paths := make([]string, 0, len(p.Imports))
		for path := range p.Imports {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		for _, path := range paths {
			visit(p.Imports[path])
		}
		order = append(order, p)
	}
	for _, p := range top {
		visit(p)
	}
	// Packages are known by path. A test variant shares its path with the
	// package it tests, so a load with tests cannot be streamed.
	paths := make(map[string]bool)
	for _, p := range order {
		if paths[p.PkgPath] || p.ID != p.PkgPath {
			return fmt.Errorf("streaming scan: two packages with the path %s (%s)", p.PkgPath, p.ID)
		}
		paths[p.PkgPath] = true
	}
	for i, p := range order {
		if err := ctx.Err(); err != nil {
			return err
		}
		if p.PkgPath == "unsafe" {
			// No files: only the initializer its importers call.
			pf := &pkgFacts{Path: "unsafe", Strs: []string{"", "unsafe:init", "unsafe", "init", "func()()"},
				Funcs: []funcFact{{Key: 1, Pkg: 2, Sym: 3, Name: 3, Sig: 4, Flags: ffPkgInit}}}
			name := filepath.Join(s.dir, "facts", fmt.Sprintf("%05d.gob", i))
			if _, err := writeGob(name, pf); err != nil {
				return err
			}
			s.files = append(s.files, name)
			continue
		}
		if err := s.process(i, p); err != nil {
			return fmt.Errorf("%s: %w", p.PkgPath, err)
		}
	}
	return nil
}

// load returns the types of an already processed package.
func (s *streamScan) load(path string) (*types.Package, error) {
	if s.complete[path] {
		return s.imports[path], nil
	}
	file, ok := s.exports[path]
	if !ok {
		return nil, fmt.Errorf("package %s has not been processed", path)
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	pkg, err := gcexportdata.Read(bufio.NewReaderSize(f, 1<<16), s.fset, s.imports, path)
	if err != nil {
		return nil, fmt.Errorf("reading export data of %s: %w", path, err)
	}
	s.complete[path] = true
	return pkg, nil
}

// A streamLoadError is an error in the scanned program that the in-memory
// routes report when they load it: a file that does not parse or a
// package that does not type-check.
type streamLoadError struct{ err error }

func (e *streamLoadError) Error() string { return e.err.Error() }
func (e *streamLoadError) Unwrap() error { return e.err }

// loadError is the error for a package that does not load. Like go/packages,
// it says so when the go command is newer than the Go version govulncheck was
// built with, which is then the likely reason.
func (s *streamScan) loadError(what string, err error) error {
	err = fmt.Errorf("%s: %w", what, err)
	var built int
	if _, serr := fmt.Sscanf(runtime.Version(), "go1.%d", &built); serr == nil && built < s.goMinor {
		err = fmt.Errorf("%w\nThis application uses version go1.%d of the source-processing packages but runs version go1.%d of 'go list'. It may fail to process source files that rely on newer language features. If so, rebuild the application using a newer version of Go.", err, built, s.goMinor)
	}
	return &streamLoadError{err}
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }

func (s *streamScan) process(n int, lp *packages.Package) error {
	t0 := time.Now()
	var files []*ast.File
	// Every file the go command lists: the Go files that cgo writes for
	// the files that import "C" are files of the build cache without an
	// extension, and go/packages has taken out what is not Go.
	for _, name := range lp.CompiledGoFiles {
		f, err := parser.ParseFile(s.fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			// The parser returns what it made of a file with a syntax
			// error, without the declarations it could not read. The
			// in-memory routes refuse such a program when they load it.
			return s.loadError("parsing", err)
		}
		files = append(files, f)
	}
	info := &types.Info{
		Types:        make(map[ast.Expr]types.TypeAndValue),
		Defs:         make(map[*ast.Ident]types.Object),
		Uses:         make(map[*ast.Ident]types.Object),
		Implicits:    make(map[ast.Node]types.Object),
		Instances:    make(map[*ast.Ident]types.Instance),
		Scopes:       make(map[ast.Node]*types.Scope),
		Selections:   make(map[*ast.SelectorExpr]*types.Selection),
		FileVersions: make(map[*ast.File]string),
	}
	var typeErr error
	conf := &types.Config{
		Sizes: s.sizes,
		Error: func(err error) {
			if typeErr == nil {
				typeErr = err
			}
		},
		Importer: importerFunc(func(path string) (*types.Package, error) {
			if path == "unsafe" {
				return types.Unsafe, nil
			}
			dep := lp.Imports[path]
			if dep == nil {
				return nil, fmt.Errorf("import %q is not in the package graph", path)
			}
			return s.load(dep.PkgPath)
		}),
	}
	if lp.Module != nil && lp.Module.GoVersion != "" {
		conf.GoVersion = "go" + lp.Module.GoVersion
	} else if s.goMinor != 0 {
		// The standard library: as go/packages, the version of the go
		// command, so that one newer than go/types is refused.
		conf.GoVersion = fmt.Sprintf("go1.%d", s.goMinor)
	}
	tpkg := types.NewPackage(lp.PkgPath, lp.Name)
	if err := types.NewChecker(conf, s.fset, tpkg, info).Files(files); err != nil && typeErr == nil {
		typeErr = err
	}
	if typeErr != nil {
		// The in-memory routes refuse a program with type errors too, when
		// they load it. Facts of a package that does not type-check could
		// lack calls.
		return s.loadError("type-checking", typeErr)
	}
	s.stats.Check += time.Since(t0)

	// The packages the SSA program needs besides this one: those its code
	// refers to, and those the generic code it may instantiate refers to.
	refs := s.refs(tpkg, info)

	t1 := time.Now()
	var facts *pkgFacts
	for {
		var missing []*types.Package
		var err error
		facts, missing, err = s.build(tpkg, files, info, refs, false)
		if _, ok := err.(*keyCollisionError); ok {
			// Not for want of a package: every build would end so.
			return err
		}
		if err != nil {
			// A package the program needed was missing: build with all.
			s.stats.Retries++
			s.log("retrying %s with every package: %v", lp.PkgPath, err)
			if facts, missing, err = s.build(tpkg, files, info, refs, true); err != nil {
				return err
			}
			if len(missing) > 0 {
				return fmt.Errorf("no syntax for generic functions of %s", missing[0].Path())
			}
			break
		}
		if len(missing) == 0 {
			break
		}
		// Instances of generic functions of packages the code does not
		// name, such as the methods of a type of a field: build again
		// with those packages from syntax.
		s.stats.Retries++
		n := len(refs)
		refs = s.addRefs(tpkg, refs, missing)
		if len(refs) == n {
			return fmt.Errorf("no syntax for generic functions of %s", missing[0].Path())
		}
	}
	s.stats.Build += time.Since(t1)
	if s.heap != nil {
		// The heap while the package's syntax, types and SSA are all alive.
		if h := s.heap(); h > s.stats.MaxHeap {
			s.stats.MaxHeap, s.stats.MaxHeapPkg = h, lp.PkgPath
		}
	}

	t2 := time.Now()
	// Drop the carried functions an earlier package already wrote.
	kept := facts.Funcs[:0]
	for _, ff := range facts.Funcs {
		id := [2]uint64{maphash.String(s.seed, facts.Strs[ff.Key]), ff.Hash}
		if _, dup := s.emitted[id]; dup {
			s.stats.SkippedFuncs++
			continue
		}
		s.emitted[id] = struct{}{}
		kept = append(kept, ff)
	}
	facts.Funcs = kept
	s.stats.Funcs += len(kept)
	name := filepath.Join(s.dir, "facts", fmt.Sprintf("%05d.gob", n))
	size, err := writeGob(name, facts)
	if err != nil {
		return err
	}
	s.files = append(s.files, name)
	s.stats.FactBytes += size
	s.stats.Write += time.Since(t2)

	t3 := time.Now()
	if declaresGenerics(files) {
		s.pinned[tpkg] = &pinnedPkg{types: tpkg, files: files, info: trimToGenerics(files, info), refs: refs}
		s.stats.Pinned++
	} else {
		name := filepath.Join(s.dir, "export", fmt.Sprintf("%05d", n))
		f, err := os.Create(name)
		if err != nil {
			return err
		}
		w := bufio.NewWriterSize(f, 1<<16)
		if err := gcexportdata.Write(w, s.fset, tpkg); err != nil {
			f.Close()
			return fmt.Errorf("writing export data: %w", err)
		}
		if err := w.Flush(); err != nil {
			f.Close()
			return err
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		s.stats.ExportBytes += st.Size()
		s.exports[lp.PkgPath] = name
		// A partial copy made while reading another package's export data
		// may exist; dependents complete it from the file.
	}
	if s.pinned[tpkg] != nil {
		s.imports[lp.PkgPath] = tpkg
		s.complete[lp.PkgPath] = true
	}
	s.stats.Export += time.Since(t3)
	s.stats.Packages++
	return nil
}

// refs returns the packages the code of tpkg refers to, and those the
// pinned packages among them refer to, and so on.
func (s *streamScan) refs(tpkg *types.Package, info *types.Info) []*types.Package {
	set := make(map[*types.Package]bool)
	var add func(p *types.Package)
	add = func(p *types.Package) {
		if p == nil || p == tpkg || set[p] {
			return
		}
		set[p] = true
		if pp := s.pinned[p]; pp != nil {
			for _, q := range pp.refs {
				add(q)
			}
		}
	}
	for _, p := range tpkg.Imports() {
		add(p)
	}
	for _, obj := range info.Uses {
		add(obj.Pkg())
	}
	for _, sel := range info.Selections {
		add(sel.Obj().Pkg())
	}
	return sortedPkgs(set)
}

func sortedPkgs(set map[*types.Package]bool) []*types.Package {
	out := make([]*types.Package, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path() < out[j].Path() })
	return out
}

// addRefs adds more packages, and what the pinned ones among them refer
// to, to refs.
func (s *streamScan) addRefs(tpkg *types.Package, refs, more []*types.Package) []*types.Package {
	set := make(map[*types.Package]bool)
	for _, p := range refs {
		set[p] = true
	}
	var add func(p *types.Package)
	add = func(p *types.Package) {
		if p == nil || p == tpkg || set[p] {
			return
		}
		set[p] = true
		if pp := s.pinned[p]; pp != nil {
			for _, q := range pp.refs {
				add(q)
			}
		}
	}
	for _, p := range more {
		add(p)
	}
	return sortedPkgs(set)
}

// build makes the SSA program of one package and emits its facts.
func (s *streamScan) build(tpkg *types.Package, files []*ast.File, info *types.Info, refs []*types.Package, all bool) (facts *pkgFacts, missing []*types.Package, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("building SSA: %v", r)
		}
	}()
	prog := ssa.NewProgram(s.fset, ssa.InstantiateGenerics)
	if all {
		set := make(map[*types.Package]bool)
		for _, p := range refs {
			set[p] = true
		}
		for _, p := range s.imports {
			if !set[p] {
				refs = append(refs, p)
			}
		}
	}
	for _, p := range refs {
		if pp := s.pinned[p]; pp != nil {
			prog.CreatePackage(p, pp.files, pp.info, true)
		} else {
			prog.CreatePackage(p, nil, nil, true)
		}
	}
	spkg := prog.CreatePackage(tpkg, files, info, false)
	spkg.Build()
	t := time.Now()
	e := newEmitter(prog, spkg, s.top[tpkg.Path()])
	facts = e.run()
	s.stats.Emit += time.Since(t)
	if e.keys.err != nil {
		return nil, nil, e.keys.err
	}
	return facts, sortedPkgs(e.missingBodies), nil
}

func writeGob(name string, v any) (int64, error) {
	f, err := os.Create(name)
	if err != nil {
		return 0, err
	}
	w := bufio.NewWriterSize(f, 1<<16)
	if err := gob.NewEncoder(w).Encode(v); err != nil {
		f.Close()
		return 0, err
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	return st.Size(), nil
}

func isGenericDecl(d *ast.FuncDecl) bool {
	if d.Type.TypeParams != nil && len(d.Type.TypeParams.List) > 0 {
		return true
	}
	if d.Recv != nil && len(d.Recv.List) > 0 {
		t := d.Recv.List[0].Type
		for {
			switch x := t.(type) {
			case *ast.StarExpr:
				t = x.X
				continue
			case *ast.ParenExpr:
				t = x.X
				continue
			case *ast.IndexExpr, *ast.IndexListExpr:
				return true
			}
			break
		}
	}
	return false
}

func declaresGenerics(files []*ast.File) bool {
	for _, f := range files {
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && isGenericDecl(fd) {
				return true
			}
		}
	}
	return false
}

// trimToGenerics removes from files the bodies of the functions that are
// not generic and the initializers of package-level variables, and returns
// info without what it records about them. What is left is what SSA needs
// to create the package's members and to build instances of its generic
// functions in another program.
func trimToGenerics(files []*ast.File, info *types.Info) *types.Info {
	type span struct{ lo, hi token.Pos }
	var dropped []span
	for _, f := range files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Body != nil && !isGenericDecl(d) {
					dropped = append(dropped, span{d.Body.Pos(), d.Body.End()})
					d.Body = nil
				}
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, sp := range d.Specs {
					vs := sp.(*ast.ValueSpec)
					if len(vs.Values) > 0 {
						dropped = append(dropped, span{vs.Values[0].Pos(), vs.Values[len(vs.Values)-1].End()})
						vs.Values = nil
					}
				}
			}
		}
		f.Comments = nil
	}
	sort.Slice(dropped, func(i, j int) bool { return dropped[i].lo < dropped[j].lo })
	gone := func(p token.Pos) bool {
		i := sort.Search(len(dropped), func(i int) bool { return dropped[i].hi > p })
		return i < len(dropped) && dropped[i].lo <= p
	}
	out := &types.Info{
		Types:        make(map[ast.Expr]types.TypeAndValue),
		Defs:         make(map[*ast.Ident]types.Object),
		Uses:         make(map[*ast.Ident]types.Object),
		Implicits:    make(map[ast.Node]types.Object),
		Instances:    make(map[*ast.Ident]types.Instance),
		Scopes:       make(map[ast.Node]*types.Scope),
		Selections:   make(map[*ast.SelectorExpr]*types.Selection),
		FileVersions: info.FileVersions,
	}
	for k, v := range info.Types {
		if !gone(k.Pos()) {
			out.Types[k] = v
		}
	}
	for k, v := range info.Defs {
		if !gone(k.Pos()) {
			out.Defs[k] = v
		}
	}
	for k, v := range info.Uses {
		if !gone(k.Pos()) {
			out.Uses[k] = v
		}
	}
	for k, v := range info.Implicits {
		if !gone(k.Pos()) {
			out.Implicits[k] = v
		}
	}
	for k, v := range info.Instances {
		if !gone(k.Pos()) {
			out.Instances[k] = v
		}
	}
	for k, v := range info.Scopes {
		if !gone(k.Pos()) {
			out.Scopes[k] = v
		}
	}
	for k, v := range info.Selections {
		if !gone(k.Pos()) {
			out.Selections[k] = v
		}
	}
	return out
}
