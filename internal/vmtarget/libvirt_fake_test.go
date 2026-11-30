package vmtarget

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// statefulDomains is the part of a virsh shim that keeps the defined domains,
// the way libvirt does: `define` creates one (named by the <name> in the XML
// pilot generates, with a placeholder UUID derived from the name, unless the
// XML carries one), `undefine` removes it by name or UUID, and `domuuid` and
// `list --all --name` read what is defined. The output shapes are the ones
// captured from libvirt 12.0.0 (testdata/virsh-capture): `domuuid` prints the
// UUID and a blank line; for a missing domain it exits 1 with
// `error: failed to get domain '<name>'`; `list --all --name` prints one name
// per line and a trailing blank line.
//
// Control files next to the shim (written by the helpers below) change what the
// next calls do:
//   - <shim>.outage: every virsh call prints the file's content on stderr and
//     exits 1, the way virsh does when it cannot reach libvirt;
//   - <shim>.undefine-fails: `undefine` prints an error, exits 1, keeps the domain;
//   - <shim>.undefine-noop: `undefine` exits 0 and keeps the domain (what
//     libvirt does to a running domain: it becomes transient but still listed).
//
// The clauses go first in a case body, so they win over happyVirsh's.
const statefulDomains = `  define)
    n=$(sed -n 's/.*<name>\(.*\)<\/name>.*/\1/p' "$2" | head -n 1)
    u=$(sed -n 's/.*<uuid>\(.*\)<\/uuid>.*/\1/p' "$2" | head -n 1)
    if [ -z "$u" ]; then h=$(printf '%s' "$n" | cksum | cut -d' ' -f1); u=$(printf '%08x-0000-4000-8000-%012x' "$h" "$h"); fi
    mkdir -p "$0.d"; printf '%s\n' "$u" > "$0.d/$n"; exit 0 ;;
  domuuid)
    if [ ! -f "$0.d/$2" ]; then echo "error: failed to get domain '$2'" >&2; exit 1; fi
    printf '%s\n\n' "$(cat "$0.d/$2")"; exit 0 ;;
  list)
    for f in "$0.d"/*; do [ -e "$f" ] && echo "$(basename "$f")"; done
    echo; exit 0 ;;
  undefine)
    if [ -f "$0.undefine-fails" ]; then echo "error: Failed to undefine domain '$2'" >&2; exit 1; fi
    if [ -f "$0.undefine-noop" ]; then exit 0; fi
    for f in "$0.d"/*; do
      [ -e "$f" ] || continue
      if [ "$(basename "$f")" = "$2" ] || [ "$(cat "$f")" = "$2" ]; then rm -f "$f"; fi
    done
    exit 0 ;;
`

// virshPath is the virsh shim newTestManager wired in.
func virshPath(t *testing.T) string {
	t.Helper()
	p := os.Getenv("PILOT_VIRSH_BIN")
	if p == "" {
		t.Fatal("no virsh shim is wired")
	}
	return p
}

// definedDomains lists the domains the stateful shim holds, name to UUID.
func definedDomains(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(virshPath(t) + ".d")
	if os.IsNotExist(err) {
		return out
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(virshPath(t)+".d", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = strings.TrimSpace(string(data))
	}
	return out
}

// defineDomain puts a domain into the shim (or changes its UUID): what libvirt
// would hold after `virsh define` of someone else's domain, or after a domain
// was recreated under the same name.
func defineDomain(t *testing.T, name, uuid string) {
	t.Helper()
	dir := virshPath(t) + ".d"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(uuid+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// removeDomain removes a domain behind pilot's back, as `virsh undefine` by an
// operator would.
func removeDomain(t *testing.T, name string) {
	t.Helper()
	if err := os.Remove(filepath.Join(virshPath(t)+".d", name)); err != nil {
		t.Fatal(err)
	}
}

// shimFlag creates (on) or removes (off) a control file of the stateful shim;
// content is what the file holds (the stderr of an outage).
func shimFlag(t *testing.T, name string, on bool, content string) {
	t.Helper()
	p := virshPath(t) + "." + name
	if !on {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// libvirtOutage is what virsh printed when its daemon socket did not exist
// (captured with libvirt 12.0.0, testdata/virsh-capture/domuuid-nosocket.stderr).
func libvirtOutage(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "virsh-capture", "domuuid-nosocket.stderr"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// setOutage makes every virsh call fail as if libvirt were unreachable; off
// lets the next calls through.
func setOutage(t *testing.T, on bool) {
	t.Helper()
	shimFlag(t, "outage", on, libvirtOutage(t))
}
