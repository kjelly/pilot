package evidence

import (
	"strings"
	"testing"
)

// TestRecordShowsWhereARemoteTargetRan: a remote target's record names the
// remote by its config id, its domain and UUID and the worker binary, in
// the machine block and in the human table; a local target has no remote
// part.
func TestRecordShowsWhereARemoteTargetRan(t *testing.T) {
	r := &Record{Targets: []Target{
		{Name: "t1", Groups: []string{"dns"}, IP: "192.168.122.2", BaseImage: "/var/lib/libvirt/images/pilot/images/ubuntu-24.04-raw.qcow2", BaseImageSHA256: strings.Repeat("a", 64),
			Remote: &RemoteTarget{ID: "lab", Domain: "pilotacc-t1", DomainUUID: "e3dec9be-6805-4caf-966a-911558d240c6", WorkerSHA256: strings.Repeat("b", 64)}},
		{Name: "local", IP: "192.168.122.9", BaseImage: "/x/base.qcow2"},
	}}
	md, err := r.Markdown(nil)
	if err != nil {
		t.Fatal(err)
	}
	text := string(md)
	for _, want := range []string{
		`"remote": {`, `"id": "lab"`, `"domain": "pilotacc-t1"`, `"domain_uuid": "e3dec9be-6805-4caf-966a-911558d240c6"`,
		"- `t1` ran on remote `lab` as domain `pilotacc-t1` (UUID `e3dec9be-6805-4caf-966a-911558d240c6`), worker SHA-256 `" + strings.Repeat("b", 64) + "`",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("record is missing %q", want)
		}
	}
	if strings.Count(text, `"remote": {`) != 1 || strings.Contains(text, "`local` ran on remote") {
		t.Errorf("the local target got a remote part:\n%s", text)
	}
}
