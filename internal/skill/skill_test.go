package skill

import (
	"strings"
	"testing"
)

// checkFrontmatter returns the problems of a SKILL.md: the frontmatter
// between the first two "---" lines needs name: snag and a description of
// 1..1024 characters, and the whole file must fit in 12 KiB.
func checkFrontmatter(b []byte) []string {
	var probs []string
	if len(b) > 12*1024 {
		probs = append(probs, "file is larger than 12 KiB")
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return append(probs, `first line is not "---"`)
	}
	end := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			end = i
			break
		}
	}
	if end < 0 {
		return append(probs, `no closing "---"`)
	}
	fields := map[string]string{}
	for _, l := range lines[1:end] {
		if k, v, ok := strings.Cut(l, ":"); ok {
			fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	if fields["name"] != "snag" {
		probs = append(probs, "name is not snag")
	}
	switch d := fields["description"]; {
	case d == "":
		probs = append(probs, "description is empty")
	case len(d) > 1024:
		probs = append(probs, "description is longer than 1024 characters")
	}
	return probs
}

func TestSkillFrontmatter(t *testing.T) {
	if probs := checkFrontmatter(Content()); len(probs) > 0 {
		t.Errorf("SKILL.md: %v", probs)
	}
}

// Each bad sample is caught, so the check above can fail.
func TestSkillFrontmatterCatchesBadSamples(t *testing.T) {
	good := "---\nname: snag\ndescription: does things\n---\nbody\n"
	if probs := checkFrontmatter([]byte(good)); len(probs) > 0 {
		t.Fatalf("good sample: %v", probs)
	}
	for _, bad := range []string{
		"name: snag\ndescription: x\n",
		"---\nname: snag\ndescription: x\n",
		"---\nname: other\ndescription: x\n---\n",
		"---\nname: snag\n---\n",
		"---\nname: snag\ndescription:   \n---\n",
		"---\nname: snag\ndescription: " + strings.Repeat("x", 1025) + "\n---\n",
		good + strings.Repeat("x", 12*1024),
	} {
		if len(checkFrontmatter([]byte(bad))) == 0 {
			t.Errorf("not caught: %.80q", bad)
		}
	}
}

func TestSkillContentIsCopy(t *testing.T) {
	a := Content()
	a[0] ^= 0xff
	if Content()[0] == a[0] {
		t.Fatal("Content returned shared bytes")
	}
}

// The safety rules keep the local CA the user's decision, name every
// setting that makes a proxy terminate client TLS and both ways to get a
// CA, and the Go test section names the module's option and accessor.
func TestSkillCARule(t *testing.T) {
	c := strings.Join(strings.Fields(string(Content())), " ")
	for _, want := range []string{"`snag cert init`, which only the user runs", "Never create or trust one on the user's behalf, and never replace it",
		"`--ephemeral-ca` on `snag run` or `snag up`", "`snag run --ephemeral-ca`", "`SNAG_CA_CERT` names a file holding its root certificate",
		"`tls.client: terminate`", "`pg.client_tls: terminate`", "`mysql.client_tls: terminate`",
		"terminates client TLS `snagtc.WithClientTLS`", "`CACertPool(ctx)`"} {
		if !strings.Contains(c, want) {
			t.Errorf("SKILL.md lacks %q", want)
		}
	}
}
