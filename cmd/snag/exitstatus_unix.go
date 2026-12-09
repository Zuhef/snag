//go:build unix

package main

import (
	"os"
	"syscall"
)

// exitStatus returns the shell-style exit status of a finished process:
// its exit code, or 128+N when signal N killed it. A nil state (the
// process never finished) is codeRunFailure.
func exitStatus(ps *os.ProcessState) int {
	if ps == nil {
		return codeRunFailure
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}
