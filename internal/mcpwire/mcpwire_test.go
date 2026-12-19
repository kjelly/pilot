package mcpwire

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func entry(p, content string) FileEntry {
	return FileEntry{Path: p, Size: int64(len(content)), SHA256: SHA256Hex([]byte(content))}
}

func TestContentDigestIgnoresOrderButNotContentPathOrSize(t *testing.T) {
	a := []FileEntry{entry("hosts.yml", "x"), entry("group_vars/a.yml", "y")}
	b := []FileEntry{a[1], a[0]}
	da, err := ContentDigest(a)
	if err != nil {
		t.Fatal(err)
	}
	db, err := ContentDigest(b)
	if err != nil {
		t.Fatal(err)
	}
	if da != db {
		t.Fatal("digest depends on file order")
	}
	for name, changed := range map[string][]FileEntry{
		"content": {entry("hosts.yml", "z"), a[1]},
		"path":    {entry("hosts2.yml", "x"), a[1]},
		"size":    {{Path: "hosts.yml", Size: 2, SHA256: a[0].SHA256}, a[1]},
		"removed": {a[0]},
	} {
		dc, err := ContentDigest(changed)
		if err != nil {
			t.Fatal(err)
		}
		if dc == da {
			t.Errorf("digest unchanged after changing %s", name)
		}
	}
}

func TestContentDigestRejectsBadEntries(t *testing.T) {
	if _, err := ContentDigest([]FileEntry{entry("a", "x"), entry("a", "y")}); err == nil {
		t.Error("duplicate path accepted")
	}
	if _, err := ContentDigest([]FileEntry{{Path: "a", Size: 1, SHA256: "nothex"}}); err == nil {
		t.Error("invalid sha256 accepted")
	}
}

func TestSnapshotHeaderRoundTripAndLimits(t *testing.T) {
	n, err := ParseSnapshotHeader(SnapshotHeader(1234))
	if err != nil || n != 1234 {
		t.Fatalf("round trip = %d, %v", n, err)
	}
	for _, bad := range []string{
		"PILOT-MCP-SNAPSHOT 12",           // no newline
		"PILOT-MCP-SNAPSHOT  12\n",        // double space
		"PILOT-MCP-SNAPSHOT -1\n",         // sign
		"PILOT-MCP-SNAPSHOT 1234567890\n", // ten digits
		"PILOT-MCP-SNAPSHOT 99999999\n",   // over MaxStreamBytes
		"pilot-mcp-snapshot 12\n",
	} {
		if _, err := ParseSnapshotHeader(bad); err == nil {
			t.Errorf("header %q accepted", bad)
		}
	}
}

func TestReadyRoundTrip(t *testing.T) {
	line, err := FormatReady(Ready{Protocol: Protocol, SessionID: strings.Repeat("a", 32), Mode: ModeObserve, Env: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, ReadyPrefix) || !strings.HasSuffix(line, "\n") || strings.Count(line, "\n") != 1 {
		t.Fatalf("ready line %q is not one prefixed line", line)
	}
	got, err := ParseReady(line)
	if err != nil || got.Env != "prod" || got.Mode != ModeObserve {
		t.Fatalf("ParseReady = %+v, %v", got, err)
	}
	if _, err := ParseReady(`PILOT-MCP-READY {"protocol":"other"}`); err == nil {
		t.Error("foreign protocol accepted")
	}
}

func TestErrorLineRoundTripAndExitCodes(t *testing.T) {
	line := ErrorLine(CodeEnvMismatch, "host a has env prod\nnot staging")
	if strings.Count(line, "\n") != 1 {
		t.Fatalf("error line %q spans lines", line)
	}
	code, msg, ok := ParseErrorLine("noise\n" + line + "\n")
	if !ok || code != CodeEnvMismatch || !strings.Contains(msg, "not staging") {
		t.Fatalf("ParseErrorLine = %q %q %v", code, msg, ok)
	}
	if _, _, ok := ParseErrorLine("panic: boom\ngoroutine 1"); ok {
		t.Error("panic text parsed as an error line")
	}
	cases := map[string]int{CodeCommandInvalid: 64, CodeProtocolUnsupported: 64, CodeEnvMismatch: 65, CodeChangesetInvalid: 65, CodeRuntimeError: 66, CodeRawNotAuthorized: 65}
	for c, want := range cases {
		if got := ExitCode(c); got != want {
			t.Errorf("ExitCode(%s) = %d, want %d", c, got, want)
		}
	}
}

func TestCheckSnapshotPath(t *testing.T) {
	for _, ok := range []string{"hosts.yml", "group_vars/all.yml", "monitoring/snmp/x.yaml", ".gitignore", "docs/readme.md", "contractsx/a", ".gitx/a", "Docs/verificationx/a",
		// Ignorable code points are fine in ordinary names (a ZWJ emoji).
		"docs/\U0001F469\u200d\U0001F4BB-onboarding.md", "a/\ufeffb", "x/contracts/a", "x/.vault"} {
		if err := CheckSnapshotPath(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "/etc/passwd", "../x", "a/../b", "a//b", "./a", "a/", "a\\b", "a\x00b", "a\nb",
		".vault/main.yaml", ".pilot/x", ".pilot-data/x", "contracts/docker.yaml", "docs/verification/docker.md", ".git/config", ".vault",
		// A case-insensitive clone (macOS) resolves these to the reserved
		// directories, and HFS+ also drops the ignorable code points.
		".GIT/config", ".Git", ".VAULT/main.yaml", "Contracts/docker.yaml", "docs/Verification/docker.md",
		".g\u200cit/config", "contract\u017f/x",
		// Git refuses a .git component anywhere in a path.
		"x/.git/config", "a/b/.Git/HEAD", "x/.g\u200dit/config", "x/.git"} {
		if err := CheckSnapshotPath(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCheckSnapshotPathLengthLimits(t *testing.T) {
	name := strings.Repeat("n", MaxNameBytes)
	if err := CheckSnapshotPath("d/" + name); err != nil {
		t.Errorf("a %d-byte component rejected: %v", MaxNameBytes, err)
	}
	if err := CheckSnapshotPath("d/" + name + "n"); err == nil {
		t.Errorf("a %d-byte component accepted", MaxNameBytes+1)
	}
	long := strings.Repeat("a/", MaxPathBytes/2) + "x"
	if err := CheckSnapshotPath(long); err == nil {
		t.Errorf("a %d-byte path accepted", len(long))
	}
}

// FoldCollision is linear in the length of a path, however deep: a 1 MB
// path of one-letter components (each prefix a new folded key) must not
// take quadratic time.
func TestFoldCollisionIsLinear(t *testing.T) {
	deep := strings.Repeat("a/", 1<<19) + "x"
	start := time.Now()
	if a, b := FoldCollision([]string{deep, strings.Repeat("a/", 1<<19) + "y"}); a != "" {
		t.Fatalf("FoldCollision = %q, %q", a[:10], b[:10])
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("FoldCollision on a 1 MB path took %v", d)
	}
}

func TestFoldPath(t *testing.T) {
	for _, pair := range [][2]string{{"ALL.yml", "all.yml"}, {"contract\u017f", "contracts"}, {"a\u200cll.yml", "all.yml"}, {"\u212a", "k"}} {
		if FoldPath(pair[0]) != FoldPath(pair[1]) {
			t.Errorf("FoldPath(%q) != FoldPath(%q)", pair[0], pair[1])
		}
	}
	if FoldPath("a.yml") == FoldPath("b.yml") || FoldPath("a/b") == FoldPath("ab") {
		t.Error("FoldPath merges different names")
	}
}

func TestFoldCollision(t *testing.T) {
	for _, paths := range [][]string{
		{"a.yml", "A.yml"},
		{"host_vars/web/a.yml", "host_vars/WEB/b.yml"},
		{"a", "A/b"},
		{"x/a\u200cll.yml", "x/all.yml"},
	} {
		if a, b := FoldCollision(paths); a == "" || b == "" {
			t.Errorf("FoldCollision(%q) found nothing", paths)
		}
	}
	for _, paths := range [][]string{{"a/x", "a/y", "b"}, {"hosts.yml", "group_vars/all.yml", "group_vars/b.yml"}, {"a/b", "a/b"}} {
		if a, b := FoldCollision(paths); a != "" {
			t.Errorf("FoldCollision(%q) = %q, %q", paths, a, b)
		}
	}
}

func TestValidators(t *testing.T) {
	for _, e := range []string{"sandbox", "staging", "prod"} {
		if !ValidEnv(e) {
			t.Errorf("env %s rejected", e)
		}
	}
	if ValidEnv("production") || ValidEnv("") {
		t.Error("unknown env accepted")
	}
	if !ValidSessionID(strings.Repeat("0a", 16)) || ValidSessionID(strings.Repeat("A", 32)) || ValidSessionID("abc") {
		t.Error("session id validation wrong")
	}
}

func TestCheckTools(t *testing.T) {
	observe := map[string]bool{"pilot_edit_inspect": true, "pilot_edit_plan": true, "pilot_diagnose_sudo": true}
	if err := CheckTools(ModeObserve, observe); err != nil {
		t.Fatal(err)
	}
	if err := CheckTools(ModeEdit, observe); err == nil {
		t.Error("edit without pilot_edit_apply accepted")
	}
	withRepair := map[string]bool{"pilot_repair_plan": true}
	for k := range observe {
		withRepair[k] = true
	}
	if err := CheckTools(ModeObserve, withRepair); err == nil || !strings.Contains(err.Error(), "pilot_repair_plan") {
		t.Errorf("repair tool not reported: %v", err)
	}
	observe["pilot_edit_apply"] = true
	if err := CheckTools(ModeObserve, observe); err == nil {
		t.Error("observe with pilot_edit_apply accepted")
	}
}

// Raw mode is wire-visible in four places: the mode list, the grant id
// pattern, the ready line and the version document. Each has a case that
// must pass and a case that must not.
func TestRawModeAndGrantIDValidators(t *testing.T) {
	for _, m := range []string{ModeObserve, ModeEdit, ModeRaw} {
		if !ValidMode(m) {
			t.Errorf("mode %q rejected", m)
		}
	}
	for _, m := range []string{"", "repair", "RAW", "raw ", "Observe", "diagnose"} {
		if ValidMode(m) {
			t.Errorf("mode %q accepted", m)
		}
	}
	if !slices.Equal(Modes, []string{"observe", "edit", "raw"}) {
		t.Errorf("Modes = %v", Modes)
	}
	if !ValidGrantID(strings.Repeat("0a", 16)) {
		t.Error("a 32-hex grant id was rejected")
	}
	for _, bad := range []string{"", "abc", strings.Repeat("A", 32), strings.Repeat("0a", 16) + "0", strings.Repeat("0a", 15) + "0", "../" + strings.Repeat("0", 29), strings.Repeat("0a", 15) + "0g", strings.Repeat("0a", 16) + "\n"} {
		if ValidGrantID(bad) {
			t.Errorf("grant id %q accepted", bad)
		}
	}
}

func TestCheckToolsRaw(t *testing.T) {
	raw := func(extra ...string) map[string]bool {
		names := map[string]bool{"pilot_edit_inspect": true, "pilot_edit_plan": true, "pilot_diagnose_sudo": true, "pilot_diagnose_run": true}
		for _, e := range extra {
			names[e] = true
		}
		return names
	}
	if err := CheckTools(ModeRaw, raw()); err != nil {
		t.Fatalf("raw set rejected: %v", err)
	}
	// What a raw session must never gain: workspace writes, active probes, repair.
	for _, extra := range []string{"pilot_edit_apply", "pilot_diagnose_snmp_probe", "pilot_repair_plan", "pilot_repair_apply"} {
		if err := CheckTools(ModeRaw, raw(extra)); err == nil || !strings.Contains(err.Error(), extra) {
			t.Errorf("raw with %s: %v", extra, err)
		}
	}
	missing := raw()
	delete(missing, "pilot_diagnose_run")
	if err := CheckTools(ModeRaw, missing); err == nil || !strings.Contains(err.Error(), "missing pilot_diagnose_run") {
		t.Errorf("raw without pilot_diagnose_run: %v", err)
	}
	// pilot_diagnose_run stays forbidden everywhere else.
	for _, mode := range []string{ModeObserve, ModeEdit} {
		names := map[string]bool{"pilot_edit_inspect": true, "pilot_edit_plan": true, "pilot_diagnose_sudo": true, "pilot_diagnose_run": true}
		if mode == ModeEdit {
			names["pilot_edit_apply"] = true
		}
		if err := CheckTools(mode, names); err == nil || !strings.Contains(err.Error(), "unexpected pilot_diagnose_run") {
			t.Errorf("%s with pilot_diagnose_run: %v", mode, err)
		}
	}
	// The observe and edit lists did not change.
	if !slices.Equal(RequiredTools(ModeObserve), []string{"pilot_edit_inspect", "pilot_edit_plan", "pilot_diagnose_sudo"}) ||
		!slices.Equal(RequiredTools(ModeEdit), []string{"pilot_edit_inspect", "pilot_edit_plan", "pilot_diagnose_sudo", "pilot_edit_apply"}) ||
		!slices.Equal(ForbiddenTools(ModeObserve), []string{"pilot_diagnose_snmp_probe", "pilot_diagnose_run", "pilot_edit_apply"}) ||
		!slices.Equal(ForbiddenTools(ModeEdit), []string{"pilot_diagnose_snmp_probe", "pilot_diagnose_run"}) {
		t.Errorf("observe/edit lists changed: %v %v %v %v", RequiredTools(ModeObserve), RequiredTools(ModeEdit), ForbiddenTools(ModeObserve), ForbiddenTools(ModeEdit))
	}
}

func TestReadyCarriesTheRawGrantOnlyForRawSessions(t *testing.T) {
	grant := strings.Repeat("0a", 16)
	line, err := FormatReady(Ready{Protocol: Protocol, SessionID: strings.Repeat("b", 32), Mode: ModeRaw, Env: "prod", RawGrant: grant, RawNotAfter: "2026-12-19T01:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseReady(line)
	if err != nil || got.Mode != ModeRaw || got.RawGrant != grant || got.RawNotAfter != "2026-12-19T01:00:00Z" {
		t.Fatalf("ParseReady = %+v, %v", got, err)
	}
	// An observe or edit ready line is byte-for-byte what it was before raw mode.
	plain, err := FormatReady(Ready{Protocol: Protocol, SessionID: strings.Repeat("b", 32), Mode: ModeObserve, Env: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "raw_") {
		t.Errorf("observe ready line mentions raw: %s", plain)
	}
}

func TestVersionModesRoundTripAndOldImagesLeaveThemOut(t *testing.T) {
	data, err := json.Marshal(Version{Protocol: Protocol, PilotBinarySHA256: strings.Repeat("ab", 32), Modes: Modes})
	if err != nil {
		t.Fatal(err)
	}
	var v Version
	if err := json.Unmarshal(data, &v); err != nil || !slices.Contains(v.Modes, ModeRaw) {
		t.Fatalf("version = %+v, %v (%s)", v, err, data)
	}
	// An image from before raw mode prints no modes: a client decoding it
	// must see an empty list, never an error and never raw.
	var old Version
	if err := json.Unmarshal([]byte(`{"protocol":"`+Protocol+`","pilot_binary_sha256":"`+strings.Repeat("ab", 32)+`"}`), &old); err != nil || len(old.Modes) != 0 {
		t.Fatalf("old version = %+v, %v", old, err)
	}
}
