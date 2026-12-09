//go:build !unix

package main

import "os"

// exitStatus returns the exit code of a finished process. A nil state (the
// process never finished) or an unknown code is codeRunFailure.
func exitStatus(ps *os.ProcessState) int {
	if ps == nil {
		return codeRunFailure
	}
	if c := ps.ExitCode(); c >= 0 {
		return c
	}
	return codeRunFailure
}
