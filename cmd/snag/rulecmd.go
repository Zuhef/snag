package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// newRuleCmd builds "snag rule" and its subcommands.
func newRuleCmd(cf *clientFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rule",
		Short: "Manage fault rules of a running snag",
		Args:  noArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	addClientFlags(cmd, cf)
	cmd.AddCommand(
		newRuleAddCmd(cf),
		newRuleLsCmd(cf),
		newRuleGetCmd(cf),
		newRuleSetCmd(cf),
		newRuleEachCmd(cf, "rm NAME...", "Remove rules", []string{"remove", "delete"},
			func(ctx context.Context, c *client.Client, name string) (string, error) {
				return "removed rule " + name, c.DeleteRule(ctx, name)
			}),
		newRuleEachCmd(cf, "on NAME...", "Enable rules", []string{"enable"},
			func(ctx context.Context, c *client.Client, name string) (string, error) {
				_, err := c.EnableRule(ctx, name)
				return "rule " + name + " on", err
			}),
		newRuleEachCmd(cf, "off NAME...", "Disable rules", []string{"disable"},
			func(ctx context.Context, c *client.Client, name string) (string, error) {
				_, err := c.DisableRule(ctx, name)
				return "rule " + name + " off", err
			}),
	)
	return cmd
}

// newRuleEachCmd builds a command that runs fn for every NAME argument.
func newRuleEachCmd(cf *clientFlags, use, short string, aliases []string,
	fn func(ctx context.Context, c *client.Client, name string) (string, error)) *cobra.Command {
	return &cobra.Command{
		Use:     use,
		Aliases: aliases,
		Short:   short,
		Args:    minArgs(1),
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			for _, name := range args {
				msg, err := fn(ctx, c, name)
				if err != nil {
					return fmt.Errorf("rule %s: %w", name, err)
				}
				fmt.Fprintln(cmd.OutOrStdout(), msg)
			}
			return nil
		}),
	}
}

// typedValuesHelp explains how "key=value" values are typed.
const typedValuesHelp = `Each value takes the type of its field in the rule schema: text fields keep
the text as written (sqlstate=40001, headers.x-id=42 and path=true are
strings, and a JSON-quoted "..." value loses its quotes), number fields
need a number (ms=300), true/false fields need true or false, durations are
written like 30s or 1m, timestamps are RFC 3339 (2026-12-10T00:00:00Z),
and object or list fields take JSON (match={"path":"/x"}). null clears an
optional field that is not text (trigger.percent=null, match.headers=null,
expires_at=null); an empty value clears an optional text field such as
match.path or abort.body (match.path=). ttl=10m gives the rule a new
deadline ten minutes from now and expires_at=<RFC 3339>|null sets or
removes it; the ttl itself is not stored. Unknown fields are errors that
list the valid ones. The keys of json_mutate.set are paths into the body, so
everything after "set." is one key (json_mutate.set.user.name=bob sets
user.name); there null removes the entry, so set a JSON null with
json_mutate.set={"user.name":null}.`

// newRuleAddCmd builds "snag rule add".
func newRuleAddCmd(cf *clientFlags) *cobra.Command {
	var (
		file, preset, ttl string
		s                 ruleSpec
	)
	cmd := &cobra.Command{
		Use:   "add (-f FILE | --preset NAME --proxy P | --name R --proxy P --action ...) [--ttl D]",
		Short: "Add rules from a file, a preset or flags",
		Long: `Add a rule. Three forms:

  -f FILE            a rule (or a list of rules) in YAML or JSON; "-" reads stdin
  --preset NAME      a rule applying a preset (see "snag preset ls")
  --action ...       a rule built from flags

--action is "kind", "kind.param=value" or "kind={json}"; several --action
flags naming the same kind fill one action. --trigger is "always" or
"kind=value" (percent=5, every_nth=4, window.on=30s). --match is
"field=value" (method=POST, path=/v1/*, statement=^update,
headers.x-user=alice, redis_command=get, redis_category=write).
--trigger, --match and --scope also adjust a preset. A preset's suggested
match (snag preset ls, MATCH column) is used only when no --match is given.

--ttl D (10ms..168h) deletes the rule D after it is added, so a forgotten
fault cannot outlive the test that needed it. With -f it applies to every
rule of the file and replaces any expires_at the file sets.

` + typedValuesHelp + `

With -f and a list, every rule is checked against the running config before
any is added, so an invalid rule (or a name already in use) adds nothing. If
another client changes the config in between and a later add fails, the
rules already added by this command are removed again.`,
		Example: `  snag rule add --name slow --proxy api --action delay.ms=3000 --trigger every_nth=4
  snag rule add --name flaky --proxy api --action abort.status=503 --trigger percent=5 --match path=/v1/*
  snag rule add --name mobile --proxy api --preset 3g --ttl 10m
  snag rule add --name ro --proxy cache --match redis_category=write --action redis_error.preset=redis_readonly
  snag rule add --name cold --proxy cache --match redis_command=get --match 'redis_key=session:*' --action redis_miss
  snag rule add --name lost --proxy cache --match 'redis_command=incr*' --action redis_drop
  snag rule add --name dl --proxy db --match 'statement=^\s*update' --action mysql_error.preset=mysql_deadlock
  snag rule add -f rule.yaml`,
		Args: noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			d, err := ttlFlag(cmd, ttl)
			if err != nil {
				return err
			}
			rs, err := rulesFromFlags(cmd, file, preset, s)
			if err != nil {
				return err
			}
			for i := range rs {
				if d != nil {
					v := *d
					rs[i].TTL = &v
				}
			}
			return addRules(ctx, cmd.OutOrStdout(), c, rs)
		}),
	}
	f := cmd.Flags()
	f.StringVarP(&file, "file", "f", "", "rule file (YAML or JSON, one rule or a list); \"-\" reads stdin")
	f.StringVar(&preset, "preset", "", "build the rule from a preset")
	f.StringVar(&s.name, "name", "", `rule name (with --preset, default: the preset name with "_" replaced by "-")`)
	f.StringVar(&s.proxy, "proxy", "", "proxy name, or * for every proxy")
	f.StringVar(&s.scope, "scope", "", "counter scope: rule, route or connection")
	f.BoolVar(&s.disabled, "disabled", false, "add the rule disabled")
	f.StringArrayVar(&s.actions, "action", nil, "action: kind or kind.param=value (repeatable)")
	f.StringArrayVar(&s.triggers, "trigger", nil, "trigger: always or kind=value (repeatable for nested fields)")
	f.StringArrayVar(&s.matches, "match", nil, "match: field=value (repeatable)")
	f.StringVar(&ttl, "ttl", "", "delete the rule after this duration (10ms..168h, e.g. 10m)")
	return cmd
}

// ttlFlag parses a --ttl value; nil when the flag was not given. Only the
// syntax is checked here: the server checks the range.
func ttlFlag(cmd *cobra.Command, v string) (*rules.Duration, error) {
	if !cmd.Flags().Changed("ttl") {
		return nil, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return nil, usageError(fmt.Errorf("--ttl: want a positive duration such as 30s or 10m, got %q", clean(v)))
	}
	rd := rules.Duration(d)
	return &rd, nil
}

// addRules adds rs in order, all or nothing. A single rule is one atomic
// POST. For several, the API has no batch insert and no conditional PUT,
// so every rule is first checked together: names must be new and unique,
// a deadline a rule sets must not have passed, and the current config
// plus all of rs must pass POST /v1/validate. Only
// then are the rules added one by one. A change made by another client
// between the check and the adds can still make a later add fail; the
// rules this call already added are then removed again (best effort), and
// the error says what happened to each.
func addRules(ctx context.Context, out io.Writer, c *client.Client, rs []rules.Rule) error {
	if len(rs) > 1 {
		if err := checkRules(ctx, c, rs); err != nil {
			return err
		}
	}
	var added []string
	for _, r := range rs {
		got, err := c.AddRule(ctx, r)
		if err != nil {
			if len(added) == 0 {
				return fmt.Errorf("add rule %s: %w", clean(r.Name), err)
			}
			// Roll back even when ctx was cancelled (the add may have
			// failed because of that), but not forever.
			msg, lines := "add rule "+clean(r.Name)+": ", []string(nil)
			var ae *client.APIError
			if errors.As(err, &ae) && len(ae.Errors) > 0 {
				msg += apiHeadline(ae)
				for _, fe := range ae.Errors {
					lines = append(lines, fieldLine(fe))
				}
			} else {
				msg += err.Error()
			}
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
			lines = append(lines, rollbackRules(rctx, out, c, added)...)
			cancel()
			return &detailError{msg: msg, lines: lines, err: err}
		}
		added = append(added, got.Name)
		fmt.Fprintf(out, "added rule %s on %s: %s\n", clean(got.Name), clean(got.Proxy), ruleSummary(*got))
	}
	return nil
}

// rollbackTimeout bounds the removal of the rules a failed batch added.
const rollbackTimeout = 10 * time.Second

// rollbackRules removes the rules a failed batch added, reporting each
// removal on out, and returns the lines that describe the outcome.
func rollbackRules(ctx context.Context, out io.Writer, c *client.Client, names []string) []string {
	var lines []string
	for _, name := range names {
		if err := c.DeleteRule(ctx, name); err != nil {
			lines = append(lines, fmt.Sprintf("rule %s was added and could not be removed again: %v", clean(name), err))
			continue
		}
		fmt.Fprintf(out, "removed rule %s again\n", clean(name))
	}
	if len(lines) == 0 {
		lines = append(lines, "the rules added before the failure were removed again, so nothing was kept (the config may have changed concurrently: retry)")
	}
	return lines
}

// checkRules validates a batch of new rules against the running config
// without changing anything.
func checkRules(ctx context.Context, c *client.Client, rs []rules.Rule) error {
	seen := make(map[string]bool, len(rs))
	var problems []string
	for _, r := range rs {
		if seen[r.Name] {
			problems = append(problems, fmt.Sprintf("rule %s: appears more than once in the file", clean(r.Name)))
		}
		seen[r.Name] = true
	}
	cfg, err := c.Config(ctx)
	if err != nil {
		return err
	}
	for _, r := range cfg.Rules {
		if seen[r.Name] {
			problems = append(problems, fmt.Sprintf("rule %s: a rule with this name already exists", clean(r.Name)))
		}
	}
	if len(problems) == 0 {
		// A deadline that has passed is not a problem in a config (the
		// rule would be deleted), so the validation below does not report
		// it; adding the rule would be refused.
		p, err := pastDeadlines(ctx, c, rs)
		if err != nil {
			return err
		}
		problems = append(problems, p...)
	}
	if len(problems) == 0 {
		base := len(cfg.Rules)
		cfg.Rules = append(cfg.Rules, rs...)
		res, err := c.Validate(ctx, cfg)
		if err != nil {
			return err
		}
		if !res.OK {
			for _, fe := range res.Errors {
				problems = append(problems, batchProblem(fe, base, rs))
			}
			if len(problems) == 0 {
				problems = append(problems, "the rules are not valid")
			}
		}
	}
	if len(problems) == 0 {
		return nil
	}
	return &detailError{msg: fmt.Sprintf("no rule added, %d problem(s):", len(problems)), lines: problems}
}

// pastDeadlines lists the rules of rs that set an expires_at (and no ttl,
// which would replace it) that is not after the server's clock.
func pastDeadlines(ctx context.Context, c *client.Client, rs []rules.Rule) ([]string, error) {
	var now time.Time
	fetched := false
	var problems []string
	for i, r := range rs {
		if r.TTL != nil || r.ExpiresAt == nil {
			continue
		}
		if !fetched {
			st, err := c.State(ctx)
			if err != nil {
				return nil, err
			}
			now, fetched = st.Now, true
		}
		if !r.ExpiresAt.Time().After(now) {
			problems = append(problems, fmt.Sprintf("rule %s (#%d): expires_at: is in the past", clean(r.Name), i+1))
		}
	}
	return problems, nil
}

// batchProblem describes a validation problem of the config with the new
// rules appended at index base: problems inside a new rule name it and
// use paths relative to it.
func batchProblem(fe rules.FieldError, base int, rs []rules.Rule) string {
	if rest, ok := strings.CutPrefix(fe.Field, "rules["); ok {
		if end := strings.IndexByte(rest, ']'); end > 0 {
			if i, err := strconv.Atoi(rest[:end]); err == nil && i >= base && i-base < len(rs) {
				field := strings.TrimPrefix(rest[end+1:], ".")
				return fmt.Sprintf("rule %s (#%d): %s", clean(rs[i-base].Name), i-base+1, fieldLine(rules.FieldError{Field: field, Message: fe.Message}))
			}
		}
	}
	return fieldLine(fe)
}

// rulesFromFlags builds the rules "snag rule add" adds.
func rulesFromFlags(cmd *cobra.Command, file, preset string, s ruleSpec) ([]rules.Rule, error) {
	flagged := s.name != "" || s.proxy != "" || s.scope != "" || s.disabled ||
		len(s.actions) > 0 || len(s.triggers) > 0 || len(s.matches) > 0
	switch {
	case file != "":
		if flagged || preset != "" {
			return nil, usageError(errors.New("-f cannot be combined with other rule flags"))
		}
		data, err := readInput(file, cmd.InOrStdin())
		if err != nil {
			return nil, err
		}
		return decodeRules(data)
	case preset != "":
		if len(s.actions) > 0 {
			return nil, usageError(errors.New("--preset cannot be combined with --action"))
		}
		if s.proxy == "" {
			return nil, usageError(errors.New("--preset needs --proxy"))
		}
		base, err := rules.PresetRule(preset, s.proxy, s.name)
		if err != nil {
			return nil, err
		}
		if m, ok := rules.PresetMatch(preset); ok && len(s.matches) == 0 {
			base.Match = m
		}
		doc, err := toGenericMap(base)
		if err != nil {
			return nil, err
		}
		r, err := ruleFromDoc(doc, s)
		if err != nil {
			return nil, err
		}
		return []rules.Rule{r}, nil
	default:
		if s.name == "" || s.proxy == "" || len(s.actions) == 0 {
			return nil, usageError(errors.New("give -f FILE, --preset NAME --proxy P, or --name, --proxy and at least one --action"))
		}
		r, err := ruleFromDoc(nil, s)
		if err != nil {
			return nil, err
		}
		return []rules.Rule{r}, nil
	}
}

// ruleFromDoc applies the flags to base and decodes the result strictly.
func ruleFromDoc(base map[string]any, s ruleSpec) (rules.Rule, error) {
	doc, err := buildRuleDoc(base, s)
	if err != nil {
		return rules.Rule{}, usageError(err)
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return rules.Rule{}, err
	}
	var r rules.Rule
	if err := rules.DecodeJSON(b, &r); err != nil {
		return rules.Rule{}, err
	}
	r.Enabled = !s.disabled
	return r, nil
}

// toGenericMap converts a value to its JSON object form.
func toGenericMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	g, err := decodeGeneric(b)
	if err != nil {
		return nil, err
	}
	m, ok := g.(map[string]any)
	if !ok {
		return nil, errors.New("not a JSON object")
	}
	return m, nil
}

// decodeRules decodes one rule or a list of rules from YAML or JSON.
func decodeRules(data []byte) ([]rules.Rule, error) {
	list := false
	asJSON := isJSON(data)
	if asJSON {
		list = strings.HasPrefix(strings.TrimLeft(string(data), " \t\r\n"), "[")
	} else {
		// Refuse a document over the decoder's value limit before
		// yaml.v3 builds its whole node tree.
		if err := rules.CheckYAMLSize(data); err != nil {
			return nil, err
		}
		var n yaml.Node
		if err := yaml.Unmarshal(data, &n); err != nil {
			return nil, fmt.Errorf("parse rule file: %w", err)
		}
		list = len(n.Content) == 1 && n.Content[0].Kind == yaml.SequenceNode
	}
	decode := rules.DecodeYAML
	if asJSON {
		decode = rules.DecodeJSON
	}
	if list {
		var rs []rules.Rule
		if err := decode(data, &rs); err != nil {
			return nil, err
		}
		if len(rs) == 0 {
			return nil, errors.New("the rule file has no rules")
		}
		return rs, nil
	}
	var r rules.Rule
	if err := decode(data, &r); err != nil {
		return nil, err
	}
	return []rules.Rule{r}, nil
}

// newRuleLsCmd builds "snag rule ls".
func newRuleLsCmd(cf *clientFlags) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List rules in evaluation order with how often they fired",
		Args:    noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			state, err := c.State(ctx)
			if err != nil {
				return err
			}
			rs := state.Rules
			if rs == nil {
				rs = []rules.Rule{}
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), rs)
			}
			st, err := c.Stats(ctx)
			if err != nil {
				return err
			}
			t := newTable(cmd.OutOrStdout(), "NAME", "PROXY", "STATE", "TRIGGER", "ACTIONS", "FIRED", "EXPIRES")
			for _, r := range rs {
				t.row(r.Name, r.Proxy, ruleState(r, state.ScenarioRules), triggerSummary(r.Trigger), actionKinds(r.Actions),
					strconv.FormatUint(st.Rules[r.Name].Fired, 10), expiresIn(r.ExpiresAt, state.Now))
			}
			if err := t.flush(); err != nil {
				return err
			}
			return writeRuleNotes(cmd.OutOrStdout(), rs, state.ScenarioRules)
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// newRuleGetCmd builds "snag rule get".
func newRuleGetCmd(cf *clientFlags) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get NAME",
		Short: "Print one rule (YAML, or JSON with --json)",
		Args:  exactArgs(1),
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			r, err := c.Rule(ctx, args[0])
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), r)
			}
			b, err := yaml.Marshal(r)
			if err != nil {
				return err
			}
			if err := writeRuleGetNote(ctx, c, cmd.OutOrStdout(), r.Name); err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(b)
			return err
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// newRuleSetCmd builds "snag rule set".
func newRuleSetCmd(cf *clientFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "set NAME key.path=value...",
		Short: "Change fields of a rule live",
		Long: `Change fields of a rule with a JSON merge patch. Lists are addressed by
index: actions[0].latency.ms=300 changes the first action and keeps the
others, and actions[1]=null removes the second. Setting an object
(match={"path":"/v2/*"}) replaces it whole. Setting trigger.<kind> replaces
the trigger kind currently set. ttl=10m gives the rule a new deadline (longer
or shorter than the current one), expires_at=2026-12-10T00:00:00Z sets one
and expires_at=null removes it.

` + typedValuesHelp,
		Example: `  snag rule set slow actions[0].delay.ms=1500
  snag rule set flaky trigger.percent=20 match.path=/v2/*
  snag rule set pgfail actions[0].pg_error.sqlstate=40001
  snag rule set cache-slow 'actions[0].redis_delay.ms=500'
  snag rule set mysql-deadlock 'actions[0].mysql_error.message=Deadlock found'
  snag rule set flaky enabled=false
  snag rule set flaky ttl=10m
  snag rule set flaky expires_at=null`,
		Args: minArgs(2),
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error {
			cur, err := c.Rule(ctx, args[0])
			if err != nil {
				return err
			}
			b, err := json.Marshal(cur)
			if err != nil {
				return err
			}
			patch, err := buildRulePatch(b, args[1:])
			if err != nil {
				return usageError(err)
			}
			got, err := c.PatchRule(ctx, args[0], patch)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "updated rule %s: %s\n", clean(got.Name), ruleSummary(*got))
			return nil
		}),
	}
}

// ruleSummary describes a rule in one line.
func ruleSummary(r rules.Rule) string {
	s := fmt.Sprintf("%s, trigger %s, actions %s", onOff(r.Enabled), triggerSummary(r.Trigger), actionKinds(r.Actions))
	if r.ExpiresAt != nil {
		s += ", expires " + r.ExpiresAt.String()
	}
	return s
}

// expiresIn renders the time left until a rule's deadline as seen from the
// server's clock now, as remaining formats it ("4m12s"), or "-" for a rule
// without one.
func expiresIn(exp *rules.Timestamp, now time.Time) string {
	if exp == nil {
		return "-"
	}
	return remaining(exp.Time().Sub(now))
}

// remaining formats a time left, rounded to seconds and never negative.
// Under a second it is shown in milliseconds ("200ms"), not as "0s".
func remaining(d time.Duration) string {
	if d > 0 && d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	return max(d, 0).Round(time.Second).String()
}

// triggerSummary renders a trigger as "kind=value".
func triggerSummary(t rules.Trigger) string {
	switch {
	case t.Percent != nil:
		return "percent=" + strconv.FormatFloat(*t.Percent, 'g', -1, 64)
	case t.EveryNth != nil:
		return "every_nth=" + strconv.FormatInt(*t.EveryNth, 10)
	case t.FirstN != nil:
		return "first_n=" + strconv.FormatInt(*t.FirstN, 10)
	case t.AfterN != nil:
		return "after_n=" + strconv.FormatInt(*t.AfterN, 10)
	case t.Header != nil:
		return "header=" + clean(*t.Header)
	case t.Window != nil:
		return "window=" + t.Window.On.String() + "/" + t.Window.Off.String()
	default:
		return "always"
	}
}

// actionKinds lists the action kinds of a rule, comma separated.
func actionKinds(acts []rules.Action) string {
	if len(acts) == 0 {
		return "-"
	}
	kinds := make([]string, len(acts))
	for i, a := range acts {
		kinds[i] = string(a.Kind())
	}
	return strings.Join(kinds, ",")
}
