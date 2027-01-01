// Package dep is the copy that the replace directive of the main module
// names, which a scan without the workspace reads.
package dep

import "example.com/ldworkdep/sink"

func Do() { sink.Replaced() }
