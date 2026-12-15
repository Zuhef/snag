package rules

import (
	"maps"
	"slices"
	"sort"
)

// DeepCopy returns a copy of the config that shares no memory with c.
func (c *Config) DeepCopy() *Config {
	if c == nil {
		return nil
	}
	out := *c
	if c.Proxies != nil {
		out.Proxies = make([]ProxySpec, len(c.Proxies))
		for i := range c.Proxies {
			out.Proxies[i] = c.Proxies[i].DeepCopy()
		}
	}
	if c.Rules != nil {
		out.Rules = make([]Rule, len(c.Rules))
		for i := range c.Rules {
			out.Rules[i] = c.Rules[i].DeepCopy()
		}
	}
	out.Expect = c.Expect.DeepCopy()
	out.RetryAfter = c.RetryAfter.DeepCopy()
	out.Scenarios = deepCopyScenarios(c.Scenarios)
	out.Captures = deepCopyCaptures(c.Captures)
	out.OTel = c.OTel.DeepCopy()
	return &out
}

// DeepCopy returns a copy of the proxy spec that shares no memory with p.
func (p ProxySpec) DeepCopy() ProxySpec {
	out := p
	out.Mock = p.Mock.DeepCopy()
	if p.TLS != nil {
		t := *p.TLS
		t.CertNames = slices.Clone(t.CertNames)
		out.TLS = &t
	}
	if p.PG != nil {
		g := *p.PG
		out.PG = &g
	}
	out.MySQL = clonePtr(p.MySQL)
	return out
}

// DeepCopy returns a copy of the rule that shares no memory with r.
func (r Rule) DeepCopy() Rule {
	out := r
	out.Match.Headers = maps.Clone(r.Match.Headers)
	out.Trigger = r.Trigger.DeepCopy()
	out.TTL = clonePtr(r.TTL)
	out.ExpiresAt = clonePtr(r.ExpiresAt)
	if r.Actions != nil {
		out.Actions = make([]Action, len(r.Actions))
		for i := range r.Actions {
			out.Actions[i] = r.Actions[i].DeepCopy()
		}
	}
	return out
}

// DeepCopy returns a copy of the trigger that shares no memory with t.
func (t Trigger) DeepCopy() Trigger {
	return Trigger{
		Always:   clonePtr(t.Always),
		Percent:  clonePtr(t.Percent),
		EveryNth: clonePtr(t.EveryNth),
		FirstN:   clonePtr(t.FirstN),
		AfterN:   clonePtr(t.AfterN),
		Header:   clonePtr(t.Header),
		Window:   clonePtr(t.Window),
	}
}

// DeepCopy returns a copy of the action that shares no memory with a.
func (a Action) DeepCopy() Action {
	out := Action{
		Latency:      clonePtr(a.Latency),
		Bandwidth:    clonePtr(a.Bandwidth),
		Slicer:       clonePtr(a.Slicer),
		Stall:        clonePtr(a.Stall),
		ResetPeer:    clonePtr(a.ResetPeer),
		SlowClose:    clonePtr(a.SlowClose),
		LimitData:    clonePtr(a.LimitData),
		CorruptBytes: clonePtr(a.CorruptBytes),
		Refuse:       clonePtr(a.Refuse),
		AcceptDelay:  clonePtr(a.AcceptDelay),
		Profile:      clonePtr(a.Profile),
		Delay:        clonePtr(a.Delay),
		RateLimit:    clonePtr(a.RateLimit),
		DelayBody:    clonePtr(a.DelayBody),
		CorruptBody:  clonePtr(a.CorruptBody),
		Drop:         clonePtr(a.Drop),
		Deadline:     clonePtr(a.Deadline),
		ResetStream:  clonePtr(a.ResetStream),
		PGError:      clonePtr(a.PGError),
		PGDelay:      clonePtr(a.PGDelay),
		PGTerminate:  clonePtr(a.PGTerminate),

		RedisError:      clonePtr(a.RedisError),
		RedisDelay:      clonePtr(a.RedisDelay),
		RedisMiss:       clonePtr(a.RedisMiss),
		RedisWatchAbort: clonePtr(a.RedisWatchAbort),
		RedisDrop:       clonePtr(a.RedisDrop),
		RedisTerminate:  clonePtr(a.RedisTerminate),

		MySQLDelay:     clonePtr(a.MySQLDelay),
		MySQLTerminate: clonePtr(a.MySQLTerminate),
	}
	if a.MySQLError != nil {
		e := *a.MySQLError
		e.Rollback = clonePtr(e.Rollback)
		e.Close = clonePtr(e.Close)
		out.MySQLError = &e
	}
	deepCopySSE(a, &out)
	if a.Abort != nil {
		ab := *a.Abort
		ab.Headers = maps.Clone(a.Abort.Headers)
		ab.Code = clonePtr(a.Abort.Code)
		out.Abort = &ab
	}
	if a.Truncate != nil {
		t := *a.Truncate
		t.Fraction = clonePtr(a.Truncate.Fraction)
		t.Bytes = clonePtr(a.Truncate.Bytes)
		out.Truncate = &t
	}
	if a.JSONMutate != nil {
		j := JSONMutateAction{Delete: slices.Clone(a.JSONMutate.Delete)}
		if a.JSONMutate.Set != nil {
			j.Set = make(map[string]any, len(a.JSONMutate.Set))
			for k, v := range a.JSONMutate.Set {
				j.Set[k] = cloneAny(v)
			}
		}
		out.JSONMutate = &j
	}
	if a.SetHeaders != nil {
		out.SetHeaders = &SetHeadersAction{
			Request:  maps.Clone(a.SetHeaders.Request),
			Response: maps.Clone(a.SetHeaders.Response),
		}
	}
	if a.RemoveHeaders != nil {
		out.RemoveHeaders = &RemoveHeadersAction{
			Request:  slices.Clone(a.RemoveHeaders.Request),
			Response: slices.Clone(a.RemoveHeaders.Response),
		}
	}
	return out
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// cloneAny deep-copies JSON-like values (maps, slices, scalars).
func cloneAny(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = cloneAny(e)
		}
		return m
	case []any:
		s := make([]any, len(x))
		for i, e := range x {
			s[i] = cloneAny(e)
		}
		return s
	}
	return v
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
