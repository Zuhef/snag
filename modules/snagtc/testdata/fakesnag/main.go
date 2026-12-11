// Command fakesnag stands in for the snag binary in a test image: "up"
// fails at once with exit code 3, hangs when FAKE_MODE is "hang", and
// prints SNAG_TOKEN to stderr and exits with code 4 when FAKE_MODE is
// "print-token".
package main

import (
	"fmt"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "up" {
		os.Exit(2)
	}
	switch os.Getenv("FAKE_MODE") {
	case "hang":
		time.Sleep(time.Hour)
		return
	case "print-token":
		fmt.Fprintln(os.Stderr, "snag: token", os.Getenv("SNAG_TOKEN"))
		os.Exit(4)
	}
	fmt.Fprintln(os.Stderr, "snag: fake start failure")
	os.Exit(3)
}
