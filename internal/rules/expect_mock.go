package rules

// CheckMockExpectRefs checks max_mock_misses against the proxies the
// config declares: only an http proxy with a mock block counts misses.
// Proxies that are not in the config are not checked (the command run
// under snag run may add them). It returns nil when there is nothing to
// report.
func CheckMockExpectRefs(c *Config) ValidationErrors {
	if c == nil || c.Expect == nil {
		return nil
	}
	byName := make(map[string]*ProxySpec, len(c.Proxies))
	for i := range c.Proxies {
		byName[c.Proxies[i].Name] = &c.Proxies[i]
	}
	var errs ValidationErrors
	for i := range c.Expect.Proxies {
		pe := &c.Expect.Proxies[i]
		p, ok := byName[pe.Name]
		if pe.MaxMockMisses == nil || !ok {
			continue
		}
		if p.Protocol != ProtocolHTTP || p.Mock == nil {
			errs.add(joinIndex("expect.proxies", i)+".max_mock_misses", "proxy has no mock block")
		}
	}
	return errs
}
