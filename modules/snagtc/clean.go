package snagtc

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxFieldText bounds one piece of untrusted text quoted in an error.
const maxFieldText = 512

// cleanText makes untrusted text safe to print: invalid UTF-8, control
// characters (C0, DEL, C1) and format characters (including bidi controls)
// become '?', and the result is at most limit bytes.
func cleanText(s string, limit int) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			r = '?'
		}
		if b.Len()+utf8.RuneLen(r) > limit {
			cut := b.String()
			for len(cut) > limit-3 {
				_, n := utf8.DecodeLastRuneInString(cut)
				cut = cut[:len(cut)-n]
			}
			return cut + "..."
		}
		b.WriteRune(r)
	}
	return b.String()
}

// scrubToken returns err with every occurrence of tok replaced. It keeps
// err itself (and its chain) when tok does not occur in the text.
func scrubToken(err error, tok string) error {
	if err == nil || tok == "" || !strings.Contains(err.Error(), tok) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), tok, "[token]"))
}
