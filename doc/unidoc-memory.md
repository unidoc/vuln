# UniDoc fork: memory and speed changes to the symbol scan

Changes to `internal/vulncheck` that lower the memory and time of govulncheck's symbol scan (`-scan symbol`, the
default) on large programs. Changes 1 and 2 come from profiling a symbol scan of minio in November 2026, which the
next section describes. Change 3 followed in December 2026, for programs that still needed more than 10 GB with both.

## Why the scan needs so much memory

The symbol scan loads every package of the build from source (minio: 1318 packages, 7517 files), builds SSA for every
function, then builds a CHA call graph of the whole program, slices it from the entry points and runs VTA twice. On minio
the live heap at the high point is about 3.5 GB: SSA 0.9 GB, the `types.Info` maps 0.8 GB, syntax 0.6 GB, `go/types`
objects 0.26 GB, and the CHA graph, with 13.46 million edges, 0.64 GB.

## Change 1: drop `TypesInfo` after the SSA build (always on, in master)

After `prog.Build()`, `buildSSA` sets `TypesInfo` to nil on every loaded package. Nothing in govulncheck reads it
afterwards, and SSA keeps its own pointer to the `types.Info` of the functions that still need it. The `PackageGraph`
holds the packages to the end of the scan, so without this the maps stay alive through the call graph phase, where the
peak is.

Syntax stays: SSA functions keep their syntax (`DeleteSyntheticNodes` reads `Function.Syntax()`), and the witness code
reads package syntax for init positions.

The measurements are under "Memory and time" below.

## Change 2: no explicit CHA graph (opt in, `GOVULNCHECK_LAZY_CHA=1`)

With the environment variable set to `1`, `callGraph` does not call `cha.CallGraph`:

1. It takes `ssautil.AllFunctions(prog)` at the point where `cha.CallGraph` takes it. SSA creates some functions on
   demand (wrappers, instances of generic methods), so the list depends on what ran before it.
2. `lazyForwardSlice` computes the first forward slice from the entry points without a graph. It follows a static call's
   callee and every function an instruction refers to, and asks `chautil.LazyCallees(allFuncs)`, the function
   `cha.CallGraph` makes its edges with, for the callees of a dynamic call.
3. `vta.CallGraph(slice, nil)` builds the first VTA graph. With a nil initial graph VTA uses the same lazy CHA, built over
   the slice.

The second slice and VTA round are unchanged. Without the variable the upstream route runs, unchanged.

`internal/chautil/lazy.go` is a copy of x/tools' `go/callgraph/internal/chautil/lazy.go`, which x/vuln cannot import.
`TestChautilInStep` fails when it no longer matches the x/tools version in go.mod.

Item 2 of golang/go#57357 (closed) proposed that VTA build the CHA graph internally. x/tools' VTA now does that when it is
given no initial graph, but govulncheck still built the explicit graph for its first slice. This change removes that.

### Where the two routes differ

The CHA graph has edges only out of the functions in `ssautil.AllFunctions`, and the slice can reach functions outside
that list. In a library package, `entryPoints` takes every exported method of every type, including the exported
methods of an unexported type that is never converted to an interface. `AllFunctions` leaves those out, and the closures
and functions only they refer to. Upstream gives them no outgoing edges, so their calls resolve to nothing. The lazy route
resolves the call sites of every function in the slice. It also offers them as callees: VTA's lazy CHA is built
over the slice, so a call in a listed function can resolve to an unlisted closure or method in the slice (the consul
closures called from testify's `Mock.MethodCalled` are this case).

So the lazy graph can add edges, never remove one, and a finding can move from imported to called, never the other way.
When every top package is a main package, the entry points (`main` and `init`) are listed, and the two routes give the
same graph.

`TestLazyCHAUnlistedFunctions` pins this for both routes on four small libraries that reach `language.Parse`
(GO-2021-0113) only through such a function: an interface call in an unlisted method, the same with the implementation
also referenced from a listed function, an implementation converted to the interface only inside the unlisted method,
and a closure made in an unlisted method and called from a listed function. In each, upstream reports the vulnerability
as imported and the lazy route as called.

## Change 3: one package at a time (opt in, `GOVULNCHECK_STREAM=1`)

With the environment variable set to `1`, a symbol scan never holds the whole program's syntax, types and SSA:

1. The packages are listed without syntax or types, then parsed, type-checked and built one at a time, dependencies
   first (`stream_load.go`). A package sees its imports through export data the scan wrote for them. A package that
   declares generic functions stays in memory, cut down to those, since an instance is built where it is used.
2. What the call graph needs of each function goes to disk: its type flows, call sites and references
   (`stream_facts.go`, with VTA's flow rules in `internal/vtaflow`), under keys that are the same in every package's
   program (`stream_keys.go`).
3. The facts are joined by key, and the call graph is computed from them in the steps of `callGraph`: a slice with class
   hierarchy analysis and two rounds of VTA (`stream_solve.go`). Two different things under one key, or a function
   without facts, end the scan with an error. They never leave a call out silently.

Settings: `GOVULNCHECK_STREAM_DIR` names the directory in which each scan makes one of its own (by default the one for
temporary files), `GOVULNCHECK_STREAM_KEEP=1` leaves it there when the scan ends, and `GOVULNCHECK_STREAM_LOG=1` reports
the scan's steps, memory and time on standard error.

Limits:

- `-test` is refused: a test variant shares its path with the package it tests, and packages are known by path.
- A scan that is killed leaves its directory behind, up to a few hundred MB for a large program.
- It is slower on small programs, since the standard library's packages are built one after another.

It can find a call that the other routes miss: they list the types that can reach an interface once, before the methods
of generic types are built, and a type converted only in such a method is not on the list
(`TestStreamLateRuntimeType`).

`TestStreamDifferential` compares the three routes on whole modules, `TestStreamCases` on small ones that each hold one
hard case, and `TestVTAFlowInStep` and `TestTypeparamsInStep` fail when the code copied from x/tools no longer matches the
version in go.mod.

## The differential test

`internal/vulncheck/lazycha_test.go`, `TestLazyCHADifferential` (skipped with `-short`). For each test module of
`cmd/govulncheck/testdata` (with its test database) it runs the upstream route twice and the lazy route once, each in a
process of its own (the test binary re-executed as `TestLazyCHAHelper`), and compares the final call graph edges
(caller, call site position, callee) and the findings. An edge in both upstream runs but not in the lazy run, or any
change in the findings, fails the test; edges only in the lazy run are logged. More modules can be added with
`GOVULNCHECK_LAZY_CHA_DIFF_DIRS` (path list) and `GOVULNCHECK_LAZY_CHA_DIFF_DB` (database URL; without it only call
graphs are compared):

```
GOVULNCHECK_LAZY_CHA_DIFF_DIRS=/path/to/mod1:/path/to/mod2 \
  go test -run 'TestLazyCHADifferential/extra' -v ./internal/vulncheck/
```

Findings are compared as govulncheck writes them, so on a large program the run-to-run naming of generic instances in
call stacks (such as `byte` or `uint8`) can show up as a false difference.

Results on 28 November 2026 (Mac, Go 1.27.3), with a frozen copy of vuln.go.dev's database (modified 2026-11-24) so that
every run saw the same entries:

- **The 10 test modules that load:** identical call graphs and findings. The `nogomod` module has no go.mod and is
  skipped.
- **22 popular modules** (BurntSushi/toml, cespare/xxhash, fatih/color, gin-gonic/gin, go-chi/chi, go-yaml/yaml,
  gofrs/uuid, golang-jwt/jwt, google/go-cmp, google/uuid, gorilla/mux, hashicorp/go-multierror, joho/godotenv,
  kelseyhightower/envconfig, mattn/go-isatty, mitchellh/mapstructure, rs/zerolog, sirupsen/logrus, spf13/cobra,
  spf13/pflag, stretchr/testify and urfave/cli, at fixed commits): identical call graphs and findings, from 2,110 nodes
  and 8,475 edges (go-isatty) to 20,852 and 122,592 (gin).
- **minio, hugo and consul:** identical findings (591, 62 and 95), and 4, 1 and 7 edges only in the lazy graph, out of
  529,574, 205,919 and 748,439. Each is a call upstream misses:
  - minio: `storageRESTServer.MakeVolHandler` and `MakeVolBulkHandler` are never referenced, and their interface calls
    resolve to the two implementations, `storageRESTClient` and `xlStorageDiskIDCheck`.
  - hugo: `fileInfo.Open`, an exported method of an unexported type, calls `dirEntryMeta.Meta`.
  - consul: `startupLogger.Warn`, an exported method of an unexported type, calls two hclog loggers; testify's
    `Mock.MethodCalled` calls the closures that the `Run` methods of three mockery `_Call` types (unexported) pass it;
    and `retry.R.runAttempt` calls a closure made in `resourceBuilder.Write` (unexported), which calls an error's
    `Error` method.

  No finding moved. On minio 64 of the first slice's 92,996 functions are outside `AllFunctions`; resolving their call
  sites adds no function to the slice, and the 4 edges come from the VTA round.

The two upstream runs agreed with each other on every program.

## Memory and time

Measured on 28 November 2026 in a Linux VM (arm64, 6 CPUs, 14 GiB), with govulncheck run as a scanner runs it: in a
container with Go 1.27.3, a memory limit and no network, on the frozen database. Three interleaved rounds of each build
after a discarded warm-up; the medians. The builds are the fork before both changes (`0dde2a1`: upstream v1.10.0 and
the fork's fix for the call graph build error) and this branch with the switch off (change 1 alone) and on (both
changes). The container's peak is its cgroup's
`memory.peak`, what a container memory limit is checked against; the peak live heap is the largest live heap after a
garbage collection in `GODEBUG=gctrace=1`.

minio (7aac2a2), limit 10 GiB:

| Build | Container peak | Peak live heap | Time |
|---|---|---|---|
| before | 6,241 MiB | 3,723 MB | 52 s |
| change 1 | 5,865 MiB (-6%) | 2,953 MB | 48 s |
| changes 1 and 2 | 5,037 MiB (-19%) | 2,718 MB | 33 s (-37%) |

Every run with both changes peaked lower (4,905 to 5,178 MiB) than every run without change 2 (5,583 to 6,489 MiB). All
nine runs gave the same 590 findings. (On the Mac minio has 591: the one more comes through a file of
`github.com/mattn/go-ieproxy` that is built only on darwin.)

traefik (644b1f1, v3.8.0), limit 13 GiB: before both changes and with change 1 alone, every round was killed when
the VM, which also ran other services, ran out of memory, at 12,161 to 12,250 MiB in the container. With both changes all
three rounds finished, at 11,812 to 11,858 MiB and 189 to 216 s, with 97 findings each, about 400 MiB below where the
others were killed.

The live heap moves less than the CHA graph's size suggests. Without the graph, the largest live heap is reached
earlier, while SSA and the types are still alive before the first slice, so that phase, not the call graph, bounds what
change 2 can save. The peak live heap after a collection also depends on when the collector runs, by several hundred MB
between runs at the default `GOGC`; the container's peak is the steadier figure.

Change 3 was measured in December 2026 on linux/amd64, in a cgroup limited to 3 GiB with no swap and with transparent
huge pages off. The peak is the cgroup's `memory.peak`, which includes the source and the build cache; the module cache
and the facts were on disk:

| Program | Peak |
|---|---|
| cilium | 2,067 MiB |
| argo-cd | 1,813 MiB |
| kubernetes | 1,231 MiB |
| traefik | 1,012 MiB |
| minio | 909 MiB |
| istio | 796 MiB |

It trades time for that. On a Mac with memory to spare, kubernetes took 58 s where the lazy route took 29 s, and minio 15 s
instead of 11 s. These figures and the ones above come from different machines and limits, so compare them only roughly.

## Before turning the lazy route on by default

- Decide whether a finding that moves from imported to called through such an edge is acceptable. Every such edge found
  so far is a call that can happen.
- Offer both changes upstream.
