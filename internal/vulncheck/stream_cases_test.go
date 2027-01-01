// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestStreamCases compares the lazy and the streaming route on the
// multi-package modules of testdata/streamcases, in both directions: with
// only the main packages as top packages, where a function is reached only
// by the calls the routes find, and with every package as a top package,
// where exported functions are entry points too.
func TestStreamCases(t *testing.T) {
	if testing.Short() {
		t.Skip("loads whole modules")
	}
	dirs, err := filepath.Glob(filepath.Join("testdata", "streamcases", "*"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no modules: %v", err)
	}
	for _, dir := range dirs {
		dir, _ := filepath.Abs(dir)
		patterns := []string{"./..."}
		if _, err := os.Stat(filepath.Join(dir, "cmd")); err == nil {
			patterns = []string{"./cmd/...", "./..."}
		}
		for _, pattern := range patterns {
			name := filepath.Base(dir) + "/" + strings.NewReplacer("./", "", "...", "all", "/", "_").Replace(pattern)
			t.Run(name, func(t *testing.T) {
				lazy := runInMemory(t, dir, []string{pattern}, "lazy")
				stream := runStream(t, dir, []string{pattern})
				var sinks []string
				for k := range lazy.reach {
					if pkg, sym, _ := strings.Cut(k, " "); strings.HasSuffix(pkg, "/sink") {
						sinks = append(sinks, sym)
					}
				}
				sort.Strings(sinks)
				t.Logf("lazy %d, streaming %d; sinks the lazy route reaches: %v", len(lazy.reach), len(stream.reach), sinks)
				t.Logf("with the dependencies vulnerable: %v; with everything vulnerable: %v", lazy.dep, lazy.all)
				compareRoutes(t, "lazy", lazy, stream, true)
			})
		}
	}
}
