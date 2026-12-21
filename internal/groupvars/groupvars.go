// Package groupvars is a line-oriented editor for the flat
// "key: value" YAML files under group_vars/*.yml (see
// group_vars/dns.example.yml, group_vars/freeipa.example.yml).
//
// These files carry most of their value as Chinese-language comments
// explaining each setting — a full YAML parse-and-re-marshal would
// throw that away. Instead Doc treats the file as a slice of raw
// lines and only ever rewrites the single line a caller asks it to,
// leaving every comment, blank line, and unrelated setting byte-for-
// byte untouched.
package groupvars

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"go.yaml.in/yaml/v3"
)

// keyLineRe matches a (possibly comment-prefixed) "key: value" line:
// group 1 = leading indent, group 2 = "# " prefix if commented out
// (empty if active), group 3 = key, group 4 = value. It deliberately
// requires an ASCII identifier right after the optional "#" so it
// never matches a prose comment line (which in this repo always
// starts with Chinese text or a banner) or a nested block value.
var keyLineRe = regexp.MustCompile(`^(\s*)(#\s*)?([A-Za-z_][A-Za-z0-9_]*):\s+(\S.*?)\s*$`)

// blockScalarRe matches a bare YAML block-scalar header as a key's
// "value" — "|", "|-", "|+", ">", ">-", ">+", optionally followed by an
// explicit indentation-indicator digit (e.g. "|2"). This is the whole
// value token keyLineRe captures for a line like
// "alertmanager_config: |"; the real content lives in the indented
// lines below it, which keyLineRe's m[1]=="" requirement already
// excludes from ever being treated as their own key.
var blockScalarRe = regexp.MustCompile(`^[|>][+-]?[0-9]?$`)

// flowListRe/flowMapRe match a bare single-line YAML flow collection as a
// key's "value" — "[a, b]" or "{a: 1}". keyLineRe's (\S.*?) capture treats
// these as an ordinary scalar token exactly like blockScalarRe's case, but
// SetValue's formatValue/looksLikePlainScalar only allow bare
// alphanumeric-ish scalars — anything else gets double-quoted, so
// "editing" one of these here would turn a real YAML list/map into a YAML
// *string* (e.g. `restic_backup_paths: ["/etc"]` -> `restic_backup_paths:
// "[\"/etc\"]"`). See ListEntries/SetList for the list-editable
// replacement and FlowMapKeys for surfacing maps (no editor for those yet).
var (
	flowListRe = regexp.MustCompile(`^\[.*\]$`)
	flowMapRe  = regexp.MustCompile(`^\{.*\}$`)
)

// Entry is one editable "key: value" line, found either active or
// commented-out (i.e. shown only as an example of what could be set).
type Entry struct {
	Key         string
	Value       string
	Active      bool
	Description string // the free-text comment paragraph immediately above, if any
	Line        int    // index into the Doc's lines; pass back to SetValue/CommentOut
	// Literal reports that the value is stored as an `!unsafe` literal, which
	// Value already has unwrapped: Ansible reads it as data, never as a template.
	Literal bool
}

// ListEntry is one editable "key: [a, b, ...]" flow-list line — the
// list-shaped counterpart to Entry (see ListEntries/SetList).
type ListEntry struct {
	Key         string
	Values      []string
	Active      bool
	Description string
	Line        int // pass back to SetList/CommentOut
	// Literal has one entry per value: whether that item is stored as an
	// `!unsafe` literal (Values holds the unwrapped string).
	Literal []bool
}

// Doc is a group_vars file loaded for editing.
type Doc struct {
	lines []string
}

// Parse loads data for editing. It never fails — an unparseable line
// simply isn't offered as an editable Entry.
func Parse(data []byte) *Doc {
	return &Doc{lines: strings.Split(string(data), "\n")}
}

// Bytes renders the document back out, byte-identical to the input
// except for lines touched by SetValue/CommentOut.
func (d *Doc) Bytes() []byte {
	return []byte(strings.Join(d.lines, "\n"))
}

// Entries returns every editable key line, in file order.
//
// Only top-level lines qualify — `key: value` or `# key: value` with
// no indentation before the key (nor, for comments, after the "#").
// Indented lines are never real flat vars: active ones are the body
// of a block scalar like alertmanager_config's embedded YAML, and
// commented ones are the illustrations the example files embed in
// prose (host_vars snippets, alert-rule bodies). Offering those as
// editable rows produced phantom duplicates like three
// prometheus_site_label entries, and "setting" one rewrote a line of
// documentation. A commented default is also suppressed once the same
// key is set for real (or already offered by an earlier commented
// line), so a key never appears twice in the editor.
//
// A key whose value is a bare block-scalar header (e.g.
// "alertmanager_config: |") is excluded outright, active or commented:
// SetValue only ever rewrites the single line it's given, so "editing"
// one here would replace the "key: |" line with a plain scalar while
// leaving the block's indented body stranded as orphaned raw lines
// immediately below it — corrupt YAML, not a hypothetical (reproduced
// against group_vars/alertmanager.example.yml's alertmanager_config).
// See BlockScalarKeys for surfacing these to the user instead. A key
// whose value is a bare flow list ("[a, b]") or flow map ("{a: 1}") is
// excluded the same way — SetValue would quote it into a YAML string
// instead of leaving it a list/map. Flow lists get their own editable
// ListEntries/SetList API instead; flow maps are only surfaced via
// FlowMapKeys (no editor for those yet).
func (d *Doc) Entries() []Entry {
	var out []Entry
	seen := map[string]bool{}
	activeKeys := map[string]bool{}
	for _, line := range d.lines {
		if m := keyLineRe.FindStringSubmatch(line); m != nil && m[1] == "" && m[2] == "" {
			activeKeys[m[3]] = true
		}
	}
	for i, line := range d.lines {
		m := keyLineRe.FindStringSubmatch(line)
		if m == nil || m[1] != "" {
			continue
		}
		if blockScalarRe.MatchString(m[4]) || flowListRe.MatchString(m[4]) || flowMapRe.MatchString(m[4]) {
			continue
		}
		active := m[2] == ""
		if !active {
			if len(m[2]) > 2 { // indented illustration inside a comment block
				continue
			}
			if activeKeys[m[3]] || seen[m[3]] { // the key is already offered
				continue
			}
		}
		seen[m[3]] = true
		value, literal := parseScalar(m[4])
		out = append(out, Entry{
			Key:         m[3],
			Value:       value,
			Active:      active,
			Description: precedingComment(d.lines, i),
			Line:        i,
			Literal:     literal,
		})
	}
	return out
}

// BlockScalarKeys returns the key names of every top-level, active
// "key: |"/"key: >" block-scalar header in the document — the settings
// Entries deliberately excludes because editing them here would corrupt
// the file. Callers should surface these to the user as "edit the file
// directly for this one" rather than silently omitting them.
func (d *Doc) BlockScalarKeys() []string {
	return d.keysMatching(blockScalarRe)
}

// FlowMapKeys returns the key names of every top-level, active
// "key: {a: 1}" flow-map header in the document — excluded from Entries
// for the same reason as BlockScalarKeys, but with no editor of its own
// yet (no known setting needs one); surface these as "edit the file
// directly" too.
func (d *Doc) FlowMapKeys() []string {
	return d.keysMatching(flowMapRe)
}

// blockMapHeadRe matches an active top-level "key:" line with nothing
// after the colon — the head of a block mapping/sequence whose content is
// on the indented lines below. keyLineRe needs a value token, so these
// never become Entries at all; without BlockMapKeys they were silently
// invisible in the editor.
var blockMapHeadRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*):\s*$`)

// BlockMapKeys returns the key names of every active top-level block
// collection ("key:" followed by indented lines) — never editable here
// (SetValue rewrites one line), so callers surface them like
// BlockScalarKeys/FlowMapKeys.
func (d *Doc) BlockMapKeys() []string {
	var out []string
	for i, line := range d.lines {
		m := blockMapHeadRe.FindStringSubmatch(line)
		if m == nil || i+1 >= len(d.lines) {
			continue
		}
		next := d.lines[i+1]
		if strings.HasPrefix(next, " ") || strings.HasPrefix(next, "\t") {
			out = append(out, m[1])
		}
	}
	return out
}

func (d *Doc) keysMatching(re *regexp.Regexp) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range d.lines {
		m := keyLineRe.FindStringSubmatch(line)
		if m == nil || m[1] != "" || m[2] != "" {
			continue
		}
		if re.MatchString(m[4]) && !seen[m[3]] {
			seen[m[3]] = true
			out = append(out, m[3])
		}
	}
	return out
}

// ListEntries returns every editable flow-list ("key: [a, b]") line, in
// file order — the SetList-editable counterpart to Entries, whose plain-
// scalar detection deliberately excludes these values (see Entries).
// Active/commented-default handling mirrors Entries exactly.
func (d *Doc) ListEntries() []ListEntry {
	var out []ListEntry
	seen := map[string]bool{}
	activeKeys := map[string]bool{}
	for _, line := range d.lines {
		if m := keyLineRe.FindStringSubmatch(line); m != nil && m[1] == "" && m[2] == "" && flowListRe.MatchString(m[4]) {
			activeKeys[m[3]] = true
		}
	}
	for i, line := range d.lines {
		m := keyLineRe.FindStringSubmatch(line)
		if m == nil || m[1] != "" || !flowListRe.MatchString(m[4]) {
			continue
		}
		active := m[2] == ""
		if !active {
			if len(m[2]) > 2 {
				continue
			}
			if activeKeys[m[3]] || seen[m[3]] {
				continue
			}
		}
		seen[m[3]] = true
		values, literal := parseFlowListLiteral(m[4])
		out = append(out, ListEntry{
			Key:         m[3],
			Values:      values,
			Active:      active,
			Description: precedingComment(d.lines, i),
			Line:        i,
			Literal:     literal,
		})
	}
	return out
}

// SetValue rewrites the line at lineIdx to "<key>: <value>" (activating
// it if it was previously commented out), preserving its original
// indent and key. It is SetValueWith for an operator writer.
func (d *Doc) SetValue(lineIdx int, newValue string) error {
	return d.SetValueWith(lineIdx, newValue, ansibleliteral.Policy{})
}

// SetValueWith is SetValue for a writer with a trust policy
// (internal/ansibleliteral). An active line that already holds newValue is left
// byte for byte as it is (so a tag it carries survives, and an operator's own
// untagged `{{ ... }}` is not turned into a literal by a client that wrote the
// same text). A value that changed is written as an `!unsafe` literal when the
// policy is Client and Ansible could treat it as a template, and as it always
// was otherwise.
func (d *Doc) SetValueWith(lineIdx int, newValue string, policy ansibleliteral.Policy) error {
	indent, hash, key, err := d.splitKeyLine(lineIdx)
	if err != nil {
		return err
	}
	oldValue, oldLiteral := parseScalar(keyLineRe.FindStringSubmatch(d.lines[lineIdx])[4])
	if hash == "" && oldValue == newValue {
		return nil
	}
	literal := policy.Decide("group var "+key, newValue, oldValue == newValue, oldValue, oldLiteral)
	d.lines[lineIdx] = fmt.Sprintf("%s%s: %s", indent, key, formatScalar(newValue, literal))
	return nil
}

// SetList rewrites the line at lineIdx to "<key>: [v1, v2, ...]"
// (activating it if it was previously commented out), preserving its
// original indent and key — the flow-list counterpart to SetValue. It is
// SetListWith for an operator writer.
func (d *Doc) SetList(lineIdx int, values []string) error {
	return d.SetListWith(lineIdx, values, ansibleliteral.Policy{})
}

// SetListWith is SetList for a writer with a trust policy, item by item as
// SetValueWith decides for one value: an item the line already held keeps its
// tag, a changed item is a literal when the policy says so, and a line whose
// items did not change is left byte for byte as it is.
func (d *Doc) SetListWith(lineIdx int, values []string, policy ansibleliteral.Policy) error {
	indent, hash, key, err := d.splitKeyLine(lineIdx)
	if err != nil {
		return err
	}
	var oldValues []string
	var oldLiteral []bool
	if raw := keyLineRe.FindStringSubmatch(d.lines[lineIdx])[4]; flowListRe.MatchString(raw) {
		oldValues, oldLiteral = parseFlowListLiteral(raw)
	}
	if hash == "" && flowListRe.MatchString(keyLineRe.FindStringSubmatch(d.lines[lineIdx])[4]) && equalStrings(oldValues, values) {
		return nil
	}
	literalOf := map[string]bool{}
	for i, v := range oldValues {
		if _, seen := literalOf[v]; !seen {
			literalOf[v] = oldLiteral[i]
		}
	}
	items := make([]string, len(values))
	for i, v := range values {
		old, had := literalOf[v]
		items[i] = formatScalar(v, policy.Decide(fmt.Sprintf("group var %s item %d", key, i+1), v, had, v, old))
	}
	d.lines[lineIdx] = fmt.Sprintf("%s%s: [%s]", indent, key, strings.Join(items, ", "))
	return nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// CommentOut turns an active line back into a "# key: value" comment
// (falling back to whatever built-in default the playbook uses) — a
// no-op if the line is already commented out.
func (d *Doc) CommentOut(lineIdx int) error {
	indent, hash, key, err := d.splitKeyLine(lineIdx)
	if err != nil {
		return err
	}
	if hash != "" {
		return nil
	}
	m := keyLineRe.FindStringSubmatch(d.lines[lineIdx])
	d.lines[lineIdx] = fmt.Sprintf("%s# %s: %s", indent, key, m[4])
	return nil
}

func (d *Doc) splitKeyLine(lineIdx int) (indent, hash, key string, err error) {
	if lineIdx < 0 || lineIdx >= len(d.lines) {
		return "", "", "", fmt.Errorf("groupvars: line %d out of range", lineIdx)
	}
	m := keyLineRe.FindStringSubmatch(d.lines[lineIdx])
	if m == nil {
		return "", "", "", fmt.Errorf("groupvars: line %d is not a key: value line", lineIdx)
	}
	return m[1], m[2], m[3], nil
}

// precedingComment collects the contiguous block of free-text comment
// lines directly above lines[idx], stopping at the first blank line,
// non-comment line, or another key: value declaration (active or
// commented) — so an entry's description never bleeds into a
// neighboring entry's own line or a decorative "====" banner.
func precedingComment(lines []string, idx int) string {
	var collected []string
	for i := idx - 1; i >= 0; i-- {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || !strings.HasPrefix(trimmed, "#") || keyLineRe.MatchString(line) {
			break
		}
		collected = append(collected, trimmed)
	}
	var cleaned []string
	for i := len(collected) - 1; i >= 0; i-- {
		c := strings.TrimSpace(strings.TrimPrefix(collected[i], "#"))
		if isBannerLine(c) {
			continue
		}
		cleaned = append(cleaned, c)
	}
	return strings.Join(cleaned, "\n")
}

// isBannerLine reports whether s is a purely decorative "====...="
// section-divider line, which carries no explanatory content.
func isBannerLine(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r != '=' {
			return false
		}
	}
	return true
}

// parseScalar reads the value token of a "key: value" line (or one item of a
// flow list): the string it holds, and whether it is an `!unsafe` literal.
func parseScalar(raw string) (value string, literal bool) {
	if rest, ok := cutTag(raw); ok {
		return decodeTagged(rest), true
	}
	return unquote(raw), false
}

// cutTag returns what follows the `!unsafe` tag at the start of raw.
func cutTag(raw string) (string, bool) {
	rest, ok := strings.CutPrefix(raw, ansibleliteral.Tag)
	if !ok || rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
		return "", false
	}
	return strings.TrimSpace(rest), true
}

// decodeTagged is the string the scalar token rest holds, read the way a YAML
// parser reads it (escapes, a trailing comment); the raw text if it does not parse.
func decodeTagged(rest string) string {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(rest), &doc); err == nil && len(doc.Content) == 1 && doc.Content[0].Kind == yaml.ScalarNode {
		return doc.Content[0].Value
	}
	return unquote(rest)
}

func unquote(raw string) string {
	if len(raw) >= 2 {
		if raw[0] == '"' && raw[len(raw)-1] == '"' {
			if s, err := strconv.Unquote(raw); err == nil {
				return s
			}
		}
		if raw[0] == '\'' && raw[len(raw)-1] == '\'' {
			return strings.ReplaceAll(raw[1:len(raw)-1], "''", "'")
		}
	}
	return raw
}

// formatValue renders v the way inventory.Generate quotes scalars:
// bare when it's an unambiguous plain scalar, double-quoted otherwise.
func formatValue(v string) string {
	if v == "" || !looksLikePlainScalar(v) {
		return ansibleliteral.Scalar(v, false)
	}
	return v
}

// formatScalar is formatValue, or the `!unsafe` literal form when literal.
func formatScalar(v string, literal bool) string {
	if literal {
		return ansibleliteral.Scalar(v, true)
	}
	return formatValue(v)
}

// parseFlowList splits a bare "[a, b, ...]" flow-sequence body into its
// element strings, respecting quoted commas (e.g. "a, b") so an element
// value containing a comma isn't split apart.
func parseFlowList(raw string) []string {
	values, _ := parseFlowListLiteral(raw)
	return values
}

// parseFlowListLiteral is parseFlowList that also reports, per element,
// whether it is an `!unsafe` literal.
func parseFlowListLiteral(raw string) ([]string, []bool) {
	inner := strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	inner = strings.TrimSpace(inner)
	if inner == "" {
		return nil, nil
	}
	var out []string
	var literal []bool
	var buf strings.Builder
	var inQuote byte
	flush := func() {
		value, lit := parseScalar(strings.TrimSpace(buf.String()))
		out = append(out, value)
		literal = append(literal, lit)
		buf.Reset()
	}
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		switch {
		case inQuote == '"' && c == '\\' && i+1 < len(inner):
			// An escaped character inside a double-quoted item (`\"` in a value
			// that holds a quote) does not end the item.
			buf.WriteByte(c)
			i++
			buf.WriteByte(inner[i])
		case inQuote != 0:
			buf.WriteByte(c)
			if c == inQuote {
				inQuote = 0
			}
		case c == '"' || c == '\'':
			inQuote = c
			buf.WriteByte(c)
		case c == ',':
			flush()
		default:
			buf.WriteByte(c)
		}
	}
	flush()
	return out, literal
}

func looksLikePlainScalar(v string) bool {
	switch v {
	case "true", "false", "null", "~":
		return true
	}
	if _, err := strconv.ParseFloat(v, 64); err == nil {
		return true
	}
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case r == '.' || r == '-' || r == '_' || r == '/' || r == ':':
		default:
			return false
		}
	}
	return true
}

// mentionedKeys returns every top-level key d mentions in any form: an
// active or commented "key: value" line (the same top-level rule Entries
// uses, so an indented illustration inside a comment does not count) or an
// active block-collection head ("key:" followed by indented lines). A key
// mentioned here must never be appended again by AppendMissingFrom.
func (d *Doc) mentionedKeys() map[string]bool {
	keys := map[string]bool{}
	for _, line := range d.lines {
		if m := keyLineRe.FindStringSubmatch(line); m != nil && m[1] == "" && len(m[2]) <= 2 {
			keys[m[3]] = true
		}
		if m := blockMapHeadRe.FindStringSubmatch(line); m != nil {
			keys[m[1]] = true
		}
	}
	return keys
}

// exampleOffer is one key example offers through Entries or ListEntries.
type exampleOffer struct {
	key  string
	line int
}

func (d *Doc) offeredKeys() []exampleOffer {
	var out []exampleOffer
	for _, e := range d.Entries() {
		out = append(out, exampleOffer{key: e.Key, line: e.Line})
	}
	for _, e := range d.ListEntries() {
		out = append(out, exampleOffer{key: e.Key, line: e.Line})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].line < out[j].line })
	return out
}

// MissingKeysFrom returns, in example's file order, the top-level keys
// example offers as editable settings (Entries or ListEntries, active or
// commented) that d does not mention at all. It is how an older workspace
// copy of a group_vars file learns about settings its .example.yml gained
// later — the editor can only edit lines that already exist.
func (d *Doc) MissingKeysFrom(example *Doc) []string {
	have := d.mentionedKeys()
	var out []string
	for _, o := range example.offeredKeys() {
		if !have[o.key] {
			out = append(out, o.key)
		}
	}
	return out
}

// AppendMissingFrom appends every key MissingKeysFrom reports to the end of
// d, each preceded by a blank line and the comment paragraph directly above
// it in example, and always commented out — so the appended key falls back
// to the playbook's built-in default exactly as before, and only becomes
// active once the user edits it. Existing lines are never changed. It
// returns the appended keys.
func (d *Doc) AppendMissingFrom(example *Doc) []string {
	have := d.mentionedKeys()
	var appended []string
	for _, o := range example.offeredKeys() {
		if have[o.key] {
			continue
		}
		block := append(rawPrecedingComment(example.lines, o.line), commentedLine(example.lines[o.line]))
		// Keep the file's trailing-newline shape: insert before a final
		// empty element (the "\n" at EOF) rather than after it.
		insertAt := len(d.lines)
		if insertAt > 0 && d.lines[insertAt-1] == "" {
			insertAt--
		}
		add := append([]string{""}, block...)
		d.lines = append(d.lines[:insertAt], append(add, d.lines[insertAt:]...)...)
		have[o.key] = true
		appended = append(appended, o.key)
	}
	return appended
}

// rawPrecedingComment is precedingComment's raw-line counterpart: the
// contiguous comment lines directly above lines[idx], verbatim, minus any
// decorative "====" banner line.
func rawPrecedingComment(lines []string, idx int) []string {
	start := idx
	for i := idx - 1; i >= 0; i-- {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || !strings.HasPrefix(trimmed, "#") || keyLineRe.MatchString(lines[i]) {
			break
		}
		start = i
	}
	var out []string
	for _, line := range lines[start:idx] {
		if isBannerLine(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))) {
			continue
		}
		out = append(out, line)
	}
	return out
}

// commentedLine returns line as a commented-out "# key: value" line,
// unchanged if it already is one.
func commentedLine(line string) string {
	m := keyLineRe.FindStringSubmatch(line)
	if m == nil || m[2] != "" {
		return line
	}
	return fmt.Sprintf("%s# %s: %s", m[1], m[3], m[4])
}
