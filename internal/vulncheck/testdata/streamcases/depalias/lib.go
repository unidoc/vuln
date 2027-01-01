// Package depalias is a library whose exported types are other names for
// types of a dependency. Their methods are entry points, though no code
// here calls them and their bodies are in another package.
package depalias

import (
	"example.com/dep"
	"example.com/dep/generic"
)

type Value = dep.Value

type Pointer = *dep.Pointer

type Beside = generic.Beside

type Instance = generic.Type[int]

type Promoted = dep.Outer
