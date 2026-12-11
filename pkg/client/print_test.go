package client

import (
	"fmt"
	"strings"
	"testing"
)

// The token must not show up however a Client is formatted, as a value or
// a pointer, including verbs that bypass String and GoString.
func TestFormattingNeverShowsTheToken(t *testing.T) {
	const tok = "print-test-token-0123456789abcdef0123"
	c, err := New(DefaultBaseURL, tok)
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		for name, arg := range map[string]any{"pointer": c, "value": *c} {
			if got := fmt.Sprintf(verb, arg); strings.Contains(got, tok) || strings.Contains(got, fmt.Sprintf("%x", tok)) {
				t.Errorf("%s of a %s shows the token", verb, name)
			}
		}
	}
}
