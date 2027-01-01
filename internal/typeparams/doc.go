// Copyright 2027 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package typeparams computes the type sets and core types of type
// parameters.
//
// UniDoc fork: the other files of this package and of internal/moreiters
// are copies, unchanged but for the import path of moreiters and the notes
// above the headers, of golang.org/x/tools/internal/typeparams and
// golang.org/x/tools/internal/moreiters at x/tools v0.53.0 (the version in go.mod), which x/vuln cannot import.
// internal/vtaflow uses them as x/tools' vta does. Keep them in step with
// the x/tools version in go.mod.
package typeparams
