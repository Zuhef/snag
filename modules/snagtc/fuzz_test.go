package snagtc

import (
	"bytes"
	"encoding/binary"
	"path"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzDerivePorts(f *testing.F) {
	f.Add([]byte("version: 1\n"))
	f.Add(proxyYAML("0.0.0.0:15432"))
	f.Add(proxyYAML("[::]:1", "0.0.0.0:65535", "0.0.0.0:1"))
	f.Add(proxyYAML(":15432"))
	f.Add(proxyYAML("10.0.0.5:80"))
	f.Add(proxyYAML("0.0.0.0:0"))
	f.Add(proxyYAML("0.0.0.0:8475"))
	f.Add(proxyYAML("\x1b[31m\u202e:80"))
	f.Add([]byte("version: 1\nproxies:\n  - {name: a, protocol: tcp, listen: \"0.0.0.0:+80\", upstream: \"u:1\", allow_remote: true, enabled: false}\n"))
	f.Fuzz(func(t *testing.T, doc []byte) {
		if len(doc) > 64<<10 {
			return
		}
		cfg, err := loadConfig(doc)
		if err == nil {
			var ports []int
			ports, err = derivePorts(cfg, nil)
			if err == nil {
				if len(ports) > MaxPublishedPorts {
					t.Fatalf("%d ports", len(ports))
				}
				for _, p := range ports {
					if p < 1 || p > 65535 || p == apiPortNumber {
						t.Fatalf("port %d", p)
					}
				}
				return
			}
		}
		if msg := err.Error(); !utf8.ValidString(msg) || len(msg) > 4<<10 {
			t.Fatalf("message of %d bytes, valid UTF-8 %v", len(msg), utf8.ValidString(msg))
		}
	})
}

func FuzzAssetName(f *testing.F) {
	for _, s := range []string{"user.json", "fixtures/user.json", "../x", "/abs", "a//b", "a/", ".hidden", "a/.git/x", "x.har", "x.HaR", "a\x00b", "é", strings.Repeat("a", 129)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if checkAssetName(name) != nil {
			return
		}
		if strings.HasPrefix(name, "/") || strings.HasSuffix(strings.ToLower(name), ".har") || len(name) > 128 {
			t.Fatalf("accepted %q", name)
		}
		for seg := range strings.SplitSeq(name, "/") {
			if seg == "" || strings.HasPrefix(seg, ".") {
				t.Fatalf("accepted %q", name)
			}
		}
		if j := path.Join(AssetDir, name); !strings.HasPrefix(j, AssetDir+"/") || j != AssetDir+"/"+name {
			t.Fatalf("%q joins to %q", name, j)
		}
	})
}

func FuzzCAFingerprint(f *testing.F) {
	fp := strings.Repeat("0123456789abcdef", 4)
	for _, s := range []string{
		caRecordLine(fp),
		"x\n" + caRecordLine(fp) + caRecordLine(strings.Repeat("f", 64)),
		`time=x level=INFO msg="local CA loaded" sha256=` + fp + "\r\n",
		`time=x level=INFO msg="local CA loaded" sha256=` + fp + "0\n",
		`time=x level=INFO msg="local CA loaded" sha256=` + strings.ToUpper(fp) + "\n",
		`time=x level=INFO msg="r" a="x msg=\"local CA loaded\" sha256=` + fp + `"`,
		"",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		got, ok := caFingerprint(text)
		if !ok {
			if got != "" {
				t.Fatalf("no record but %q", got)
			}
			return
		}
		if len(got) != 64 || strings.Trim(got, "0123456789abcdef") != "" {
			t.Fatalf("fingerprint %q", got)
		}
		if !strings.Contains(text, `msg="local CA loaded" sha256=`+got) {
			t.Fatalf("%q is not in the text", got)
		}
	})
}

func FuzzReadLog(f *testing.F) {
	for _, s := range [][]byte{
		frames(1, "a\n"),
		append(frames(2, "b\n"), 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 'c'),
		append(frames(1, "cut"), 2, 0, 0),
		frames(3, "daemon error"),
		[]byte("time=x level=INFO msg=unframed\n"),
		{},
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		cr := &countingReader{r: bytes.NewReader(b)}
		text, err := readLog(cr)
		if cr.n > logTailRead || len(text) > cr.n {
			t.Fatalf("read %d bytes, kept %d", cr.n, len(text))
		}
		if err == nil && len(b) <= logTailRead && len(b) >= 8 && b[0] <= 2 && b[1]|b[2]|b[3] == 0 {
			if size := int(binary.BigEndian.Uint32(b[4:8])); size <= len(b)-8 && !strings.HasPrefix(text, string(b[8:8+size])) {
				t.Fatalf("text %q lost the first frame", text)
			}
		}
	})
}
