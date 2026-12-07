package providers

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// Issue #455: the markers a decommission playbook prints are read from what Ansible DISPLAYS, and
// ansible-core 2.22 masks a vault value wherever it is printed. The captures are real runs of a
// one-task playbook that prints the marker, with a vault-encrypted vars file whose string is the
// value "true" (PILOT_COMPONENT_DECOMMISSIONED=true) or six characters of the base64 payload
// (PILOT_SSH_RETIREMENT_V1:...): 2.19 prints the marker, 2.22 the marker with the placeholder in it
// (internal/ansible/testdata/masked-markers).

func markerCapture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "ansible", "testdata", "masked-markers", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A masked "=true" is not "already decommissioned": the component reads as still needing its
// cleanup, which is the direction a masked marker may fail (the playbook is idempotent), and the
// post-execution check cannot pass on it.
func TestGenericComponentInspectDoesNotReadAMaskedMarkerAsDecommissioned(t *testing.T) {
	inspect := func(capture string) bool {
		t.Helper()
		fake := &fakeAnsibleExecutor{fn: func([]string) (*ansible.Result, error) {
			return &ansible.Result{Stdout: markerCapture(t, capture)}, nil
		}}
		p := NewGenericComponentProvider(GenericComponentProviderConfig{
			Executor: fake, ComponentID: "host-monitoring", Inventory: "inventory.yml",
			DecommissionPlaybook: "playbooks/decommission/host-monitoring-decommission.yml",
		})
		steps, err := p.Plan(context.Background(), PlanInput{HostName: "node1"})
		if err != nil {
			t.Fatal(err)
		}
		se, err := p.ExecutorForStep(steps[0])
		if err != nil {
			t.Fatal(err)
		}
		converged, err := se.Inspect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return converged
	}
	if !inspect("component-marker-a219.txt") {
		t.Fatal("the unmasked marker PILOT_COMPONENT_DECOMMISSIONED=true must read as decommissioned")
	}
	if inspect("component-marker-a222-masked.txt") {
		t.Fatal("PILOT_COMPONENT_DECOMMISSIONED=<placeholder> read as decommissioned: a masked marker is not the marker")
	}
}

// A masked observation is an error, never a settled or a pending one: the payload is base64 of a
// JSON document with six required fields, and a placeholder in it breaks the encoding.
func TestSSHRetirementObservationRefusesAMaskedMarker(t *testing.T) {
	settled, err := retirementObservation(markerCapture(t, "ssh-retirement-a219.txt"), "h1.example.test", "a1", "sandbox")
	if err != nil || !settled {
		t.Fatalf("unmasked observation = (%v, %v), want (true, nil)", settled, err)
	}
	settled, err = retirementObservation(markerCapture(t, "ssh-retirement-a222-masked.txt"), "h1.example.test", "a1", "sandbox")
	if err == nil || settled {
		t.Fatalf("masked observation = (%v, %v), want an error and not settled", settled, err)
	}
}
