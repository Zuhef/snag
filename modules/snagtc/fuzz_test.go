package snagtc

import (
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
