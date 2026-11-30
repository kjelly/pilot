package cmd

import (
	"strings"
	"testing"
)

// Issue #456, the host half: the identity lock reads the host it locks, and the connection
// settings it locks with, from `ansible-inventory --list` run with the playbook's own `-e @vault`.
// ansible-core 2.22 and later print a placeholder for every vault-decrypted value, so a lock that
// read the placeholder as an address, a host name or a target group either failed by accident
// (sshdial rejects "$" in a host name: "invalid host") or, when the host's name was masked, found
// no variables for the host and locked the inventory name with the playbook's settings ignored.
// The listings are real captures of ansible-core 2.22.0 (see reconcile_golang_masked_output_test.go);
// the lock runs the production derivation (identityLockTarget) with the real ansible, ansible-config
// and ansible-inventory for everything else. A lock that cannot know what the playbook will use
// refuses, naming the masking; it does not guess and it does not refuse a listing for holding a
// masked value it never reads (every `-e @.vault/main.yaml` run on 2.22 has some).

// maskedLockVars is a plain extra-vars file whose listing, run through the real tool, holds no
// placeholder: the -e @ argument the fake recognizes.
func maskedLockVars(t *testing.T) string {
	t.Helper()
	return writeVarsFile(t, "some_variable: some-value\n")
}

const maskedDomainInventory = `all:
  children:
    freeipa-server:
      hosts:
        ipa-1.lab.example.test:
          ansible_host: 192.0.2.10
          ansible_user: root
          freeipa_roster_file: .vault/ipa-identity.yaml
`

const varlessHostInventory = `all:
  children:
    freeipa-server:
      hosts:
        ipa-1:
    web:
      hosts:
        web-1:
`

func TestIdentityLockTargetRefusesWhatAnsibleMasked(t *testing.T) {
	for _, tc := range []struct {
		name      string
		inventory string
		replay    maskedReplay
		want      []string // in the refusal
		notWant   []string // not in it
	}{
		// AC7 (H1): ansible_host comes from the vault file. On the base the lock fails by accident,
		// with sshdial's "invalid host" for the placeholder, which says nothing of the cause.
		{name: "H1: ansible_host is masked", inventory: effectiveInventory, replay: maskedReplay{runVars: "host-masked-list.stdout"},
			want: []string{"ansible_host", "ipa-1", "2.22"}, notWant: []string{"invalid host"}},
		// AC8 (H2): the host's name holds a vault value (the domain), so its hostvars key and its
		// group list entry are masked. The base finds no variables for the real name and returns the
		// inventory name as the target, with ansible_host and ansible_user ignored, and no error.
		{name: "H2: the name of the host is masked in the listing", inventory: maskedDomainInventory, replay: maskedReplay{runVars: "host-key-masked-list.stdout"},
			want: []string{"ipa-1.lab.example.test", "2.22"}},
		// AC9 (H3): target_group comes from the vault file. Nothing says which group the playbook
		// runs on, and the base takes the placeholder for a host pattern.
		{name: "H3: target_group is masked", inventory: effectiveInventory, replay: maskedReplay{extraVars: "target-group-list.stdout"},
			want: []string{"target_group", "2.22"}},
		// A variable NAME of the extra vars that holds a vault value is masked (a vault value "group"
		// prints target_group as target_<placeholder>): the key is not found, which is not "unset".
		// The base reads the group as the default one and derives the lock for the wrong target.
		{name: "H3b: the name target_group is masked in the extra vars", inventory: effectiveInventory, replay: maskedReplay{extraVars: "extra-vars-name-masked-list.stdout"},
			want: []string{"2.22", "target_group"}},
		// (iv): a masked number makes a listing that is not JSON; the failure names the masking
		// instead of an "invalid character".
		{name: "the run's listing does not parse: a masked number", inventory: effectiveInventory, replay: maskedReplay{runVars: "number-masked-list.stdout"},
			want: []string{"2.22"}},
		{name: "the extra-vars-only listing does not parse: a masked number", inventory: effectiveInventory, replay: maskedReplay{extraVars: "extra-vars-number-masked-list.stdout"},
			want: []string{"2.22"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv := writeEffectiveInventory(t, tc.inventory)
			calls := maskedInventoryReplay(t, tc.replay)
			host, target, err := lockTargetFor(t, inv, nil, "-e", "@"+maskedLockVars(t))
			if err == nil {
				t.Fatalf("the lock was derived from masked output without a refusal: host %q, target %+v (calls %v)", host, target, calls())
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal does not say %q: %v", want, err)
				}
			}
			for _, not := range tc.notWant {
				if strings.Contains(err.Error(), not) {
					t.Errorf("the refusal says %q, which is the accident this change replaces: %v", not, err)
				}
			}
			if strings.Contains(err.Error(), "some-value") {
				t.Errorf("the refusal shows a value: %v", err)
			}
		})
	}
}

// The twins that must not refuse (AC10's relatives, and the reason the lock does not refuse a
// listing for holding the placeholder anywhere: on ansible-core 2.22 every `-e @.vault/main.yaml`
// lock would then refuse, which is #455's undecided question).
func TestIdentityLockTargetStillReadsWhatAnsibleDidNotMask(t *testing.T) {
	t.Run("a masked variable the lock does not read is no refusal", func(t *testing.T) {
		// run-vars-list.stdout masks ipa_admin_password and the others; ansible_host and
		// ansible_user are real values: the lock follows them.
		inv := writeEffectiveInventory(t, effectiveInventory)
		maskedInventoryReplay(t, maskedReplay{runVars: "run-vars-list.stdout"})
		host, target, err := lockTargetFor(t, inv, nil, "-e", "@"+maskedLockVars(t))
		if err != nil {
			t.Fatalf("a listing with masked variables the lock does not read was refused: %v", err)
		}
		if host != "ipa-1" || target.Host != "192.0.2.10" || target.User != "root" {
			t.Fatalf("host %q, target %+v: want ipa-1 at 192.0.2.10 as root", host, target)
		}
	})

	t.Run("a host with no variables, named by its group, in a listing that holds the placeholder for another host", func(t *testing.T) {
		// varless-host-list.stdout: ipa-1 has no entry in _meta.hostvars (it has no variables), web-1's
		// group_vars are encrypted and masked. The groups name ipa-1, so its absence is no masking.
		inv := writeEffectiveInventory(t, varlessHostInventory)
		maskedInventoryReplay(t, maskedReplay{runVars: "varless-host-list.stdout"})
		host, target, err := lockTargetFor(t, inv, nil, "-e", "@"+maskedLockVars(t))
		if err != nil {
			t.Fatalf("a host the groups name, with no variables of its own, was refused: %v", err)
		}
		if host != "ipa-1" || target.Host != "ipa-1" {
			t.Fatalf("host %q, target %+v: want the inventory name for a host with no ansible_host", host, target)
		}
	})

	t.Run("a host with no variables and a listing with no placeholder is as before", func(t *testing.T) {
		inv := writeEffectiveInventory(t, varlessHostInventory)
		host, target, err := lockTargetFor(t, inv, nil)
		if err != nil {
			t.Fatal(err)
		}
		if host != "ipa-1" || target.Host != "ipa-1" {
			t.Fatalf("host %q, target %+v", host, target)
		}
	})

	t.Run("a listing with no placeholder: target_group is read as before and moves the lock", func(t *testing.T) {
		// Real tools only: no placeholder in the extra vars, and `-e target_group=other` points the
		// playbook, and so the lock, at the other group's host.
		inv := writeEffectiveInventory(t, effectiveInventory)
		host, target, err := lockTargetFor(t, inv, nil, "-e", "target_group=other")
		if err != nil || host != "ipa-2" || target.Host != "192.0.2.30" {
			t.Fatalf("host %q, target %+v, err %v: want ipa-2 at 192.0.2.30", host, target, err)
		}
	})

	t.Run("the extra vars say nothing of target_group while masking other values", func(t *testing.T) {
		// extra-vars-list.stdout: masked ipa_domain and ipa_admin_password, no target_group.
		inv := writeEffectiveInventory(t, effectiveInventory)
		maskedInventoryReplay(t, maskedReplay{extraVars: "extra-vars-list.stdout"})
		host, _, err := lockTargetFor(t, inv, nil, "-e", "@"+maskedLockVars(t))
		if err != nil || host != "ipa-1" {
			t.Fatalf("host %q, err %v: the default target group was not used", host, err)
		}
	})
}
