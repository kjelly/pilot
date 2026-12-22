package rawgrant

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
)

// sshKeygen returns the ssh-keygen the tests use. A machine without one skips
// the tests that need it, but CI must not: a skipped signature test would
// leave the verification unproven there (same rule as requireRestic).
func sshKeygen(t testing.TB) string {
	t.Helper()
	for _, dir := range []string{"/usr/bin", "/bin"} {
		p := filepath.Join(dir, "ssh-keygen")
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return p
		}
	}
	if os.Getenv("CI") != "" {
		t.Fatal("ssh-keygen is required in CI: install openssh-client")
	}
	t.Skip("ssh-keygen is not installed")
	return ""
}

// runKeygen runs ssh-keygen with a time limit and no terminal, so a prompt
// or a hang fails the test instead of stopping it.
func runKeygen(t testing.TB, stdin []byte, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sshKeygen(t), args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("ssh-keygen %v: %v: %s", args, err, errb.String())
	}
	return out.Bytes()
}

// signer is a throwaway SSH key, made for one test.
type signer struct {
	path string
	pub  string // "ssh-ed25519 AAAA..."
}

func newSigner(t testing.TB, name string) signer {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	runKeygen(t, nil, "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", path)
	pub, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(pub))
	return signer{path: path, pub: fields[0] + " " + fields[1]}
}

// sign makes an SSHSIG signature over data in namespace.
func (s signer) sign(t testing.TB, namespace string, data []byte) []byte {
	t.Helper()
	return runKeygen(t, data, "-Y", "sign", "-n", namespace, "-f", s.path)
}

// signersLine is an allowed_signers line that lets s sign as principal in the
// grant namespace.
func (s signer) signersLine(principal string) string {
	return fmt.Sprintf("%s namespaces=%q %s\n", principal, Namespace, s.pub)
}

// fakeInventory is a HostResolver the test changes under the gate.
type fakeInventory struct {
	mu    sync.Mutex
	hosts map[string]HostInfo
	calls int
}

func newInventory(hosts ...string) *fakeInventory {
	inv := &fakeInventory{hosts: map[string]HostInfo{}}
	for i, h := range hosts {
		inv.hosts[h] = HostInfo{ResolvedAddr: fmt.Sprintf("192.0.2.%d", i+10), RemoteUser: "ops", Become: true}
	}
	return inv
}

func (i *fakeInventory) ResolveHost(_ context.Context, host string) (HostInfo, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.calls++
	info, ok := i.hosts[host]
	if !ok {
		return HostInfo{}, ErrHostNotInInventory
	}
	return info, nil
}

func (i *fakeInventory) set(host string, info HostInfo) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.hosts[host] = info
}

func (i *fakeInventory) remove(host string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	delete(i.hosts, host)
}

// clock is a settable time source.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func (c *clock) advance(d time.Duration) { c.set(c.Now().Add(d)) }

// rig is a deploy node for one test: a vault with signers and a grant, a data
// dir, an inventory and a clock inside the grant's window.
type rig struct {
	t       *testing.T
	vault   string
	data    string
	key     signer
	inv     *fakeInventory
	clk     *clock
	grantID string
	grant   map[string]any
	// signed holds the exact bytes that were signed and installed.
	signed []byte
	sig    []byte
}

// newRig installs a good grant for prod, hosts web-1 and web-2, valid from
// 2026-12-19T00:00:00Z to 01:00:00Z, with the clock at 00:10.
func newRig(t *testing.T) *rig {
	t.Helper()
	sshKeygen(t)
	r := &rig{
		t: t, vault: t.TempDir(), data: t.TempDir(), key: newSigner(t, "approver"),
		inv:     newInventory("web-1", "web-2", "db-1"),
		clk:     &clock{t: time.Date(2026, 12, 19, 0, 10, 0, 0, time.UTC)},
		grantID: testGrantID, grant: validGrantMap(),
	}
	if err := os.MkdirAll(filepath.Join(r.vault, "mcp-raw", "grants"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.writeFile("mcp-raw/allowed_signers", []byte(r.key.signersLine("alice@example.invalid")))
	r.resign()
	return r
}

func (r *rig) writeFile(rel string, data []byte) {
	r.t.Helper()
	p := filepath.Join(r.vault, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// resign re-encodes r.grant, signs it with r.key and installs both files.
func (r *rig) resign() {
	r.t.Helper()
	data, err := json.Marshal(r.grant)
	if err != nil {
		r.t.Fatal(err)
	}
	r.install(data, r.key.sign(r.t, Namespace, data))
}

// install writes grant bytes and a signature under the grant id.
func (r *rig) install(grant, sig []byte) {
	r.t.Helper()
	r.signed, r.sig = grant, sig
	r.writeFile("mcp-raw/grants/"+r.grantID+".json", grant)
	r.writeFile("mcp-raw/grants/"+r.grantID+".json.sig", sig)
}

// ansibleReports is an AnsibleVersion probe that reports the first line of
// `ansible --version` for ansible-core version.
func ansibleReports(version string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return "ansible [core " + version + "]", nil }
}

// supportedAnsible is the probe of a deploy node on the default series.
var supportedAnsible = ansibleReports(ansible.DefaultSeries + ".0")

func (r *rig) config(session string) Config {
	return Config{
		Env: "prod", SessionID: session, GrantID: r.grantID, ContentDigest: testDigest,
		CommitSHA: strings.Repeat("c", 40), PilotBinarySHA256: strings.Repeat("d", 64), ClientUser: "bob",
		VaultDir: r.vault, DataDir: r.data, Hosts: r.inv, AnsibleVersion: supportedAnsible, Now: r.clk.Now,
	}
}

func (r *rig) start(session string) (*Gate, error) {
	return Start(context.Background(), r.config(session))
}

func (r *rig) mustStart(session string) *Gate {
	r.t.Helper()
	g, err := r.start(session)
	if err != nil {
		r.t.Fatalf("Start: %v", err)
	}
	r.t.Cleanup(func() { _ = g.End("shutdown") })
	return g
}

func (r *rig) claimFile() string {
	return filepath.Join(r.data, "mcp", "raw-claims", r.grantID+".json")
}

func (r *rig) auditDir(session string) string {
	return filepath.Join(r.data, "mcp", "audit", "raw", session)
}

const (
	sessionA = "11111111111111111111111111111111"
	sessionB = "22222222222222222222222222222222"
	sessionC = "33333333333333333333333333333333"
)

// eventsOf reads a session's audit files in name order.
func eventsOf(t testing.TB, dir string) []Event {
	t.Helper()
	names := auditNames(t, dir)
	var events []Event
	for _, n := range names {
		data, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		var ev Event
		if err := json.Unmarshal(data, &ev); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		if want := fmt.Sprintf("%06d-%s.json", ev.Seq, ev.Event); n != want {
			t.Fatalf("file %s holds %s", n, want)
		}
		events = append(events, ev)
	}
	return events
}

func auditNames(t testing.TB, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func eventNames(events []Event) []string {
	var names []string
	for _, e := range events {
		names = append(names, e.Event)
	}
	return names
}

func hasEvent(events []Event, name string) bool { return slices.Contains(eventNames(events), name) }

func lastEvent(t testing.TB, events []Event) Event {
	t.Helper()
	if len(events) == 0 {
		t.Fatal("no audit events")
	}
	return events[len(events)-1]
}

// denyOf requires err to be a refusal with this reason and returns it, for a
// test that goes on to look at the refusal's detail or audit error.
func denyOf(t testing.TB, err error, reason string) *DenyError {
	t.Helper()
	var d *DenyError
	if !errors.As(err, &d) {
		t.Fatalf("got %v, want a refusal with reason %s", err, reason)
	}
	if d.Reason != reason {
		t.Fatalf("reason = %s (%s), want %s", d.Reason, d.Detail, reason)
	}
	return d
}

// wantDeny requires err to be a refusal with this reason.
func wantDeny(t testing.TB, err error, reason string) {
	t.Helper()
	_ = denyOf(t, err, reason) // denyOf already failed the test if it is not that refusal
}

// The helpers below set up the files a case changes. A change that did not
// happen would leave the case testing the unchanged state and passing for the
// wrong reason, so a failure stops the test.

func mustWriteFile(t testing.TB, name string, data []byte, perm os.FileMode) {
	t.Helper()
	if err := os.WriteFile(name, data, perm); err != nil {
		t.Fatal(err)
	}
}

func mustChmod(t testing.TB, name string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(name, mode); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t testing.TB, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func mustRename(t testing.TB, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

func mustMkdir(t testing.TB, dir string, perm os.FileMode) {
	t.Helper()
	if err := os.Mkdir(dir, perm); err != nil {
		t.Fatal(err)
	}
}

// closeOrFail closes c and fails the test if the close fails.
func closeOrFail(t testing.TB, c interface{ Close() error }) {
	t.Helper()
	if err := c.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
}

// endGate ends the session and fails the test if its trail cannot be completed.
func endGate(t testing.TB, g *Gate, why string) {
	t.Helper()
	if err := g.End(why); err != nil {
		t.Errorf("End(%s): %v", why, err)
	}
}

// endCall ends the call with res and stops the test if call_end cannot be recorded.
func endCall(t testing.TB, c *Call, res CallResult) {
	t.Helper()
	if err := c.End(res); err != nil {
		t.Fatalf("call End: %v", err)
	}
}

// failingAudit is an AuditWriter that fails on a chosen event name and
// otherwise writes into a real directory.
type failingAudit struct {
	inner AuditWriter
	fail  func(name string) error
}

func (f *failingAudit) WriteEvent(name string, data []byte) error {
	if f.fail != nil {
		if err := f.fail(name); err != nil {
			return err
		}
	}
	return f.inner.WriteEvent(name, data)
}

func (f *failingAudit) Close() error { return f.inner.Close() }

func failOn(event string) func(string) error {
	return func(name string) error {
		if strings.HasSuffix(name, "-"+event+".json") {
			return errors.New("injected audit failure")
		}
		return nil
	}
}

// treeContains reports whether any file under root holds needle, or any
// path under it contains it.
func treeContains(t testing.TB, root, needle string) []string {
	t.Helper()
	var hits []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.Contains(p, needle) {
			hits = append(hits, p)
		}
		if d.Type().IsRegular() {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if bytes.Contains(data, []byte(needle)) {
				hits = append(hits, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hits
}
