package rules

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Limits for JSON paths used by json_mutate.
const (
	maxJSONPathLen   = 1024
	maxJSONPathElems = 64
	maxJSONPathIndex = 1 << 20
)

// PathElem is one step of a JSON path: an object key or an array index.
type PathElem struct {
	Key     string
	Index   int
	IsIndex bool
}

// ParseJSONPath parses a dot path such as "a.b[0].c" or "[2].name". Keys
// are any non-empty run of characters other than '.', '[' and ']'; indexes
// are non-negative decimal integers.
func ParseJSONPath(p string) ([]PathElem, error) {
	if p == "" {
		return nil, errors.New("empty path")
	}
	if len(p) > maxJSONPathLen {
		return nil, fmt.Errorf("path longer than %d bytes", maxJSONPathLen)
	}
	var out []PathElem
	i := 0
	expectKey := p[0] != '['
	for i < len(p) {
		if len(out) >= maxJSONPathElems {
			return nil, fmt.Errorf("path has more than %d elements", maxJSONPathElems)
		}
		switch {
		case p[i] == '[':
			end := strings.IndexByte(p[i:], ']')
			if end < 0 {
				return nil, fmt.Errorf("unclosed '[' at offset %d", i)
			}
			digits := p[i+1 : i+end]
			n, err := strconv.Atoi(digits)
			if err != nil || n < 0 || digits == "" || (len(digits) > 1 && digits[0] == '0') || digits[0] == '+' {
				return nil, fmt.Errorf("invalid index %q at offset %d", digits, i)
			}
			if n > maxJSONPathIndex {
				return nil, fmt.Errorf("index %d too large", n)
			}
			out = append(out, PathElem{Index: n, IsIndex: true})
			i += end + 1
			expectKey = false
			if i < len(p) {
				switch p[i] {
				case '.':
					i++
					if i == len(p) {
						return nil, errors.New("path ends with '.'")
					}
					expectKey = true
				case '[':
				default:
					return nil, fmt.Errorf("expected '.' or '[' at offset %d", i)
				}
			}
		case expectKey:
			j := i
			for j < len(p) && p[j] != '.' && p[j] != '[' && p[j] != ']' {
				j++
			}
			if j == i {
				return nil, fmt.Errorf("empty key at offset %d", i)
			}
			out = append(out, PathElem{Key: p[i:j]})
			i = j
			expectKey = false
			if i < len(p) {
				switch p[i] {
				case '.':
					i++
					if i == len(p) {
						return nil, errors.New("path ends with '.'")
					}
					expectKey = true
				case '[':
				default:
					return nil, fmt.Errorf("unexpected %q at offset %d", p[i], i)
				}
			}
		default:
			return nil, fmt.Errorf("unexpected %q at offset %d", p[i], i)
		}
	}
	return out, nil
}
