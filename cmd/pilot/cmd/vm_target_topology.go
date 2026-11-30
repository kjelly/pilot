package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/kjelly/pilot/internal/delivery"
	"github.com/kjelly/pilot/internal/evidence"
	"github.com/kjelly/pilot/internal/vmtarget"
)

// vm-target topology treats a declarative YAML spec (a list of nodes,
// each with its own base image, ansible groups, and /etc/hosts wiring)
// as the single source of truth for a multi-VM scenario like a FreeIPA
// primary+replica+client drill — replacing a hand-assembled sequence of
// `up`/`wire`/`--group` invocations where the agent has to parse one
// step's IP out of its output to build the next step's command.
var vtTopologyCmd = &cobra.Command{
	Use:   "topology",
	Short: "Bring up, wire, and inventory a multi-VM scenario from one declarative spec file",
	Long: `A topology spec (YAML) lists every node in a multi-VM scenario once,
with how to provision it, which ansible groups it belongs to, and which
peers to pin into its /etc/hosts:

  nodes:
    - name: ipa-primary
      base_image: rocky9
      groups: [ipa_masters]
      wire: [ipa-replica, ipa-ha-client]
    - name: ipa-replica
      base_image: rocky9
      groups: [ipa_replicas]
      wire: ["ipa-primary=ipa1.ipa.pilot.internal"]
    - name: ipa-ha-client
      base_image: rocky9
      groups: [ipa_clients]
      wire: [ipa-primary, ipa-replica]

'wire' entries accept the same "name" / "name=alias" form as
'vm-target wire --peer'. 'groups' feeds vmtarget.RenderGroupedInventory
(the same mechanism 'vm-target run --group' uses), so a playbook whose
'hosts:' pattern matches a real group name (e.g. ipa_masters) needs no
-e target_group=... workaround.

  pilot vm-target topology up        --topology ha.yaml
  pilot vm-target topology inventory --topology ha.yaml
  pilot vm-target topology status    --topology ha.yaml
  pilot vm-target topology down      --topology ha.yaml
  pilot vm-target topology snapshot  --topology ha.yaml --tag pre-drill
  pilot vm-target topology rollback  --topology ha.yaml --tag pre-drill
  pilot vm-target topology reset     --topology ha.yaml
  pilot vm-target topology test      --topology ha.yaml --playbook ... --verify ...

'up' provisions every not-yet-running node CONCURRENTLY (one goroutine +
one *vmtarget.Manager per node — Manager.Up holds its own in-process
lock for the whole boot/SSH wait, so goroutines sharing one Manager
would just queue; separate Managers over the same state dir do not).
This is safe: Manager.Up reserves its name via Store.Mutate (cross-
process flock) before touching disk/libvirt, closing the 2026-07-06
lost-state-entry race for good (AGENTS.md §5.1;
TestUp_ConcurrentDifferentNames_BothPersist). An already-running node
(matching name) is left alone (idempotent — safe to re-run 'up' after
adding a node to the spec). Wiring runs after every node is up, since
it needs every peer's final IP. With --fresh, 'up' instead requires every
node to be absent and creates all of them, and on failure tears down only
the nodes it created (a node's keep_on_failure: true is ignored): use it
when a later 'down' of the same spec must not remove a VM this run did not
create (every clone and session on the host shares vm-target;
scripts/topology-checkmode-test.sh).

'snapshot'/'rollback'/'reset' apply the equivalent single-VM operation to
every node in the spec concurrently, so you can checkpoint or restore an
entire multi-VM scenario (e.g. "can replica-install rerun cleanly?")
without hand-tracking each node's snapshot state. Because the "clean"
snapshot 'up' takes automatically predates wiring, 'rollback' and 'reset'
re-apply every node's declared 'wire:' peers afterward — 'snapshot' does
not, since it doesn't touch disk state.
`,
}

var (
	vtTopoSpecPath string
	vtTopoOut      string
	vtTopoTag      string
	vtTopoUpFresh  bool
)

func init() {
	vmTargetCmd.AddCommand(vtTopologyCmd)
	vtTopologyCmd.AddCommand(vtTopologyUpCmd)
	vtTopologyCmd.AddCommand(vtTopologyDownCmd)
	vtTopologyCmd.AddCommand(vtTopologyInventoryCmd)
	vtTopologyCmd.AddCommand(vtTopologyStatusCmd)
	vtTopologyCmd.AddCommand(vtTopologySnapshotCmd)
	vtTopologyCmd.AddCommand(vtTopologyRollbackCmd)
	vtTopologyCmd.AddCommand(vtTopologyResetCmd)
	vtTopologyCmd.AddCommand(vtTopologyTestCmd)

	allTopoCmds := []*cobra.Command{
		vtTopologyUpCmd, vtTopologyDownCmd, vtTopologyInventoryCmd, vtTopologyStatusCmd,
		vtTopologySnapshotCmd, vtTopologyRollbackCmd, vtTopologyResetCmd, vtTopologyTestCmd,
	}
	for _, c := range allTopoCmds {
		c.Flags().StringVar(&vtTopoSpecPath, "topology", "", "path to the topology YAML spec (required)")
		_ = c.MarkFlagRequired("topology")
	}
	vtTopologyUpCmd.Flags().BoolVar(&vtTopoUpFresh, "fresh", false, "require every node to be absent and create them all (never adopt an existing VM); on failure tear down only the nodes this run created, ignoring any node-level keep_on_failure")
	vtTopologyInventoryCmd.Flags().StringVar(&vtTopoOut, "out", "", "write the rendered inventory here instead of stdout")
	vtTopologySnapshotCmd.Flags().StringVar(&vtTopoTag, "tag", "", "snapshot tag to create on every node (required)")
	_ = vtTopologySnapshotCmd.MarkFlagRequired("tag")
	vtTopologyRollbackCmd.Flags().StringVar(&vtTopoTag, "tag", "", "snapshot tag to revert every node to (required)")
	_ = vtTopologyRollbackCmd.MarkFlagRequired("tag")

	vtTopologyTestCmd.Flags().StringVar(&vtTopoTestPlaybook, "playbook", "", "path to the playbook to run against the topology (required; e.g. playbooks/site.yml)")
	addEvidenceFlags(vtTopologyTestCmd)
	vtTopologyTestCmd.Flags().StringArrayVar(&vtTopoTestVerify, "verify", nil, "verification spec to run after apply, as 'docs/verification/<x>.md' or 'docs/verification/<x>.md=<ansible-limit>'; repeatable, at least one required")
	vtTopologyTestCmd.Flags().BoolVar(&vtTopoTestSkipLint, "skip-lint", false, "skip syntax check pre-flight")
	vtTopologyTestCmd.Flags().BoolVar(&vtTopoTestSkipCheckmode, "skip-checkmode", false, "skip the --check --diff dry-run pre-flight (only for a playbook that cannot run in check mode)")
	vtTopologyTestCmd.Flags().BoolVar(&vtTopoTestNoRollback, "no-rollback", false, "disable automatic cluster rollback on failure")
	vtTopologyTestCmd.Flags().BoolVar(&vtTopoTestEphemeral, "ephemeral", false, "provision a new topology, test it, then tear down the VMs on success or failure")
	vtTopologyTestCmd.Flags().BoolVar(&vtTopoTestKeepOnFailure, "keep-on-failure", false, "with --ephemeral, preserve the failed VM state instead of rolling back or tearing it down")
	vtTopologyTestCmd.Flags().IntVar(&vtTopoTestVerifyTimeout, "verify-timeout", 0, "per-row timeout (seconds) forwarded to `pilot verify` (0 = verify's own default)")
	_ = vtTopologyTestCmd.MarkFlagRequired("playbook")
	_ = vtTopologyTestCmd.MarkFlagRequired("verify")
}

// runTopologyNodesConcurrently runs fn once per spec node, each with the
// backend vtTopoBackend gives it: its own local *vmtarget.Manager
// (mirrors runVtTopologyUp: Snapshot/Rollback/Reset don't hold Manager's
// long in-process lock the way Up does, but a fresh Manager per goroutine
// keeps the pattern consistent and costs nothing), or the one remote
// Backend, which bounds the requests in flight to max_parallel. Returns
// the first error encountered, if any.
func runTopologyNodesConcurrently(spec *vmtarget.TopologySpec, fn func(nm vtBackend, n vmtarget.TopologyNode) error) error {
	var wg sync.WaitGroup
	errs := make([]error, len(spec.Nodes))
	for i, n := range spec.Nodes {
		wg.Add(1)
		go func(i int, n vmtarget.TopologyNode) {
			defer wg.Done()
			nm, merr := vtTopoBackend()
			if merr != nil {
				errs[i] = merr
				return
			}
			errs[i] = fn(nm, n)
		}(i, n)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// rewireTopology re-applies every node's declared 'wire:' peers. Needed
// after a cluster-wide rollback/reset: the "clean" snapshot 'up' takes
// automatically (vmtarget.go, right after boot) predates topology 'up's
// wiring loop, so reverting a node's disk to that snapshot drops its
// /etc/hosts entries.
func rewireTopology(spec *vmtarget.TopologySpec, out io.Writer) error {
	m, err := vtTopoBackend()
	if err != nil {
		return err
	}
	ctx := context.Background()
	for _, n := range spec.Nodes {
		if len(n.Wire) == 0 {
			continue
		}
		if err := wireTargetToPeers(ctx, m, out, n.Name, n.Wire); err != nil {
			return fmt.Errorf("wire %q: %w", n.Name, err)
		}
	}
	return nil
}

// ---- up ---------------------------------------------------------------

var vtTopologyUpCmd = &cobra.Command{
	Use:   "up",
	Short: "Bring up every node in a topology spec (concurrent, idempotent), then wire /etc/hosts",
	RunE:  runVtTopologyUp,
}

func runVtTopologyUp(cmd *cobra.Command, args []string) error {
	spec, err := vmtarget.LoadTopologySpec(vtTopoSpecPath)
	if err != nil {
		return err
	}
	serviceBootstrap, err := resolveTopologyServiceBootstrap(cmd.Context(), spec)
	if err != nil {
		return err
	}
	m, err := vtTopoBackend()
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	out := cmd.OutOrStdout()
	if vtTopoUpFresh {
		return runFreshTopologyUp(ctx, cmd, m, spec, serviceBootstrap)
	}
	var outMu sync.Mutex
	printf := func(format string, a ...any) {
		outMu.Lock()
		defer outMu.Unlock()
		fmt.Fprintf(out, format, a...)
	}

	// Only "no such target" means a node is absent. Any other Get error
	// (a transport failure, a worker failure) leaves its state unknown, and
	// an Up of a node that may be live must not be issued.
	var toProvision []vmtarget.TopologyNode
	for _, n := range spec.Nodes {
		existing, gerr := m.Get(ctx, n.Name)
		switch {
		case gerr == nil:
			printf("= %s already up (status=%s, ip=%s) — skipping\n", n.Name, existing.Status, existing.IP)
		case errors.Is(gerr, vmtarget.ErrNotFound):
			toProvision = append(toProvision, n)
		default:
			return fmt.Errorf("node %q: cannot tell whether it exists, so it is not created: %w", n.Name, gerr)
		}
	}

	// Provision concurrently: each node gets its own backend (a remote
	// shares one, see vtTopoBackend); locally its own *vmtarget.Manager
	// pointed at the same state/vm dirs (mirrors newSiblingManager in
	// vmtarget_test.go), because Manager.Up holds an in-process mutex
	// for its ENTIRE call — including the multi-minute boot/SSH wait —
	// so goroutines sharing one Manager would only queue, not
	// parallelize. Cross-Manager safety comes from Store.Mutate's
	// cross-process flock (AGENTS.md §5.1), not from this mutex.
	var wg sync.WaitGroup
	errs := make([]error, len(toProvision))
	for i, n := range toProvision {
		wg.Add(1)
		go func(i int, n vmtarget.TopologyNode) {
			defer wg.Done()
			nm, merr := vtTopoBackend()
			if merr != nil {
				errs[i] = merr
				return
			}
			printf("▶ provisioning %s...\n", n.Name)
			opt, operr := n.ToOptions()
			if operr != nil {
				errs[i] = operr
				return
			}
			opt.Services = serviceBootstrapForNode(serviceBootstrap, spec, n)
			tgt, uerr := nm.Up(ctx, opt)
			if uerr != nil {
				errs[i] = fmt.Errorf("node %q: %w", n.Name, uerr)
				return
			}
			printf("✓ %s up (ip=%s)\n", tgt.Name, tgt.IP)
		}(i, n)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return e
		}
	}

	for _, n := range spec.Nodes {
		if len(n.Wire) == 0 {
			continue
		}
		if err := wireTargetToPeers(ctx, m, out, n.Name, n.Wire); err != nil {
			return fmt.Errorf("wire %q: %w", n.Name, err)
		}
	}

	if order, _ := spec.Groups(); len(order) > 0 {
		fmt.Fprintf(out, "\ninventory : `pilot vm-target topology inventory%s --topology %s`\n", vtRemoteFlagFor(m), vtTopoSpecPath)
	}
	return nil
}

// runFreshTopologyUp is `topology up --fresh`: --ephemeral's provisioning
// without the test. Every node must be absent and is created by this run
// (Manager.Up refuses a name already in pilot state or libvirt, so a node
// another process creates meanwhile fails the run instead of being
// adopted). If provisioning or wiring fails, only the nodes this run
// created are torn down. On success every node belongs to the caller, so a
// later `topology down` of the same spec removes only the caller's VMs.
func runFreshTopologyUp(ctx context.Context, cmd *cobra.Command, m vtBackend, spec *vmtarget.TopologySpec, serviceBootstrap *vmtarget.ServiceBootstrap) error {
	out, errOut := cmd.OutOrStdout(), cmd.ErrOrStderr()
	if err := requireTopologyAbsent(ctx, m, spec, "--fresh", "tear it down if it is yours, or give this run's nodes names no other session uses"); err != nil {
		return err
	}
	owned, err := provisionEphemeralTopology(ctx, spec, out, false, serviceBootstrap)
	if err == nil {
		for _, n := range spec.Nodes {
			if len(n.Wire) == 0 {
				continue
			}
			if werr := wireTargetToPeers(ctx, m, out, n.Name, n.Wire); werr != nil {
				err = fmt.Errorf("wire %q: %w", n.Name, werr)
				break
			}
		}
	}
	if err != nil {
		fmt.Fprintf(errOut, "❌ topology up --fresh failed: %v. Tearing down the %d node(s) this run created...\n", err, len(owned))
		if cerr := teardownEphemeralTopology(ctx, m, out, errOut, owned); cerr != nil {
			return fmt.Errorf("%w (cleanup also failed: %v)", err, cerr)
		}
		return err
	}
	if order, _ := spec.Groups(); len(order) > 0 {
		fmt.Fprintf(out, "\ninventory : `pilot vm-target topology inventory%s --topology %s`\n", vtRemoteFlagFor(m), vtTopoSpecPath)
	}
	return nil
}

func resolveTopologyServiceBootstrap(ctx context.Context, spec *vmtarget.TopologySpec) (*vmtarget.ServiceBootstrap, error) {
	// A remote topology bootstraps without host services: where they run
	// would have to be decided on the remote host (spec §3.2).
	if r, err := vtSelectedRemote(); err != nil {
		return nil, err
	} else if r != nil {
		withCapabilities := spec.ServiceCapabilities != nil
		for _, n := range spec.Nodes {
			withCapabilities = withCapabilities || n.ServiceCapabilities != nil
		}
		if (spec.Services != "" && spec.Services != "none") || withCapabilities {
			return nil, fmt.Errorf("vm-target topology: remote %q does not support host services (services: none only, no service_capabilities)", r.ID)
		}
		return nil, nil
	}
	if spec.Services == "" || spec.Services == "none" {
		return nil, nil
	}
	if len(spec.Nodes) == 0 {
		return nil, fmt.Errorf("topology services: at least one node is required")
	}
	network := spec.Nodes[0].Network
	if network == "" {
		network = "default"
	}
	for _, n := range spec.Nodes[1:] {
		if n.Network != "" && n.Network != network {
			return nil, fmt.Errorf("topology services: all nodes must use the same libvirt network (got %q and %q)", network, n.Network)
		}
	}
	required, err := spec.ServiceRequirements()
	if err != nil {
		return nil, err
	}
	return resolveVMServiceBootstrapFor(ctx, spec.Services, network, required)
}

// ---- down ---------------------------------------------------------------

var vtTopologyDownCmd = &cobra.Command{
	Use:   "down",
	Short: "Tear down every node in a topology spec",
	RunE:  runVtTopologyDown,
}

func runVtTopologyDown(cmd *cobra.Command, args []string) error {
	spec, err := vmtarget.LoadTopologySpec(vtTopoSpecPath)
	if err != nil {
		return err
	}
	m, err := vtTopoBackend()
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	out := cmd.OutOrStdout()

	var firstErr error
	for _, n := range spec.Nodes {
		if err := m.Down(ctx, n.Name); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "✗ %s: %v\n", n.Name, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		fmt.Fprintf(out, "✓ %s down\n", n.Name)
	}
	return firstErr
}

// ---- inventory ------------------------------------------------------------

var vtTopologyInventoryCmd = &cobra.Command{
	Use:   "inventory",
	Short: "Render the grouped ansible inventory for every node's declared groups (all nodes must be running)",
	RunE:  runVtTopologyInventory,
}

// renderTopologyInventory resolves every node in the spec (each must be
// running — the inventory needs final IPs) and renders the grouped
// ansible inventory its 'groups:' declarations describe. Shared by
// 'topology inventory' (prints/writes it) and 'topology test' (stages it
// to a temp file for the apply/verify/idempotency runs).
func renderTopologyInventory(ctx context.Context, m vtBackend, spec *vmtarget.TopologySpec, specPath string) (string, error) {
	order, groups := spec.Groups()
	if len(order) == 0 {
		return "", fmt.Errorf("topology spec %s declares no node 'groups:' — nothing to render", specPath)
	}
	targetsByName := make(map[string]*vmtarget.Target, len(spec.Nodes))
	for _, n := range spec.Nodes {
		t, gerr := m.Get(ctx, n.Name)
		if gerr != nil {
			return "", fmt.Errorf("resolve node %q: %w", n.Name, gerr)
		}
		if t.Status != vmtarget.StatusRunning {
			return "", fmt.Errorf("node %q is not running (status=%s); run `pilot vm-target topology up%s --topology %s` first", n.Name, t.Status, vtRemoteFlagFor(m), specPath)
		}
		targetsByName[n.Name] = t
	}
	return vmtarget.RenderGroupedInventory(targetsByName, order, groups)
}

func runVtTopologyInventory(cmd *cobra.Command, args []string) error {
	spec, err := vmtarget.LoadTopologySpec(vtTopoSpecPath)
	if err != nil {
		return err
	}
	m, err := vtTopoBackend()
	if err != nil {
		return err
	}
	inv, err := renderTopologyInventory(context.Background(), m, spec, vtTopoSpecPath)
	if err != nil {
		return err
	}
	if vtTopoOut == "" {
		_, err := fmt.Fprint(cmd.OutOrStdout(), inv)
		return err
	}
	if err := os.WriteFile(vtTopoOut, []byte(inv), 0o644); err != nil {
		return fmt.Errorf("write inventory to %s: %w", vtTopoOut, err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "✓ wrote inventory to %s\n", vtTopoOut)
	return nil
}

// ---- status ---------------------------------------------------------------

var vtTopologyStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the live status/IP/groups of every node declared in a topology spec",
	RunE:  runVtTopologyStatus,
}

func runVtTopologyStatus(cmd *cobra.Command, args []string) error {
	spec, err := vmtarget.LoadTopologySpec(vtTopoSpecPath)
	if err != nil {
		return err
	}
	m, err := vtTopoBackend()
	if err != nil {
		return err
	}
	ctx := context.Background()

	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSTATUS\tIP\tGROUPS\tWIRE")
	for _, n := range spec.Nodes {
		status, ip := "(not up)", "-"
		if t, gerr := m.Get(ctx, n.Name); gerr == nil {
			status, ip = string(t.Status), t.IP
			if ip == "" {
				ip = "-"
			}
		}
		groups := "-"
		if len(n.Groups) > 0 {
			groups = strings.Join(n.Groups, ",")
		}
		wire := "-"
		if len(n.Wire) > 0 {
			wire = strings.Join(n.Wire, ",")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", n.Name, status, ip, groups, wire)
	}
	return tw.Flush()
}

// ---- snapshot ---------------------------------------------------------

var vtTopologySnapshotCmd = &cobra.Command{
	Use:   "snapshot",
	Short: "Snapshot every node in a topology spec under one tag (concurrent)",
	RunE:  runVtTopologySnapshot,
}

func runVtTopologySnapshot(cmd *cobra.Command, args []string) error {
	spec, err := vmtarget.LoadTopologySpec(vtTopoSpecPath)
	if err != nil {
		return err
	}
	if err := runTopologyNodesConcurrently(spec, func(nm vtBackend, n vmtarget.TopologyNode) error {
		if err := nm.Snapshot(context.Background(), n.Name, vtTopoTag); err != nil {
			return fmt.Errorf("node %q: %w", n.Name, err)
		}
		return nil
	}); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "✓ snapshotted %d node(s) as %q\n", len(spec.Nodes), vtTopoTag)
	return nil
}

// ---- rollback -------------------------------------------------------------

var vtTopologyRollbackCmd = &cobra.Command{
	Use:   "rollback",
	Short: "Revert every node in a topology spec to a snapshot tag (concurrent), then re-wire /etc/hosts",
	Long: `Reverts every node's disk to the given snapshot tag concurrently.

Because /etc/hosts wiring is written post-boot (after 'up' already
snapshots "clean"), any tag taken before wiring loses it on rollback --
this command re-applies each node's declared 'wire:' peers after every
node has reverted, mirroring 'topology up'.
`,
	RunE: runVtTopologyRollback,
}

func runVtTopologyRollback(cmd *cobra.Command, args []string) error {
	spec, err := vmtarget.LoadTopologySpec(vtTopoSpecPath)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if err := runTopologyNodesConcurrently(spec, func(nm vtBackend, n vmtarget.TopologyNode) error {
		if err := nm.Rollback(context.Background(), n.Name, vtTopoTag); err != nil {
			return fmt.Errorf("node %q: %w", n.Name, err)
		}
		return nil
	}); err != nil {
		return err
	}
	fmt.Fprintf(out, "✓ rolled back %d node(s) to %q\n", len(spec.Nodes), vtTopoTag)
	return rewireTopology(spec, out)
}

// ---- reset ------------------------------------------------------------

var vtTopologyResetCmd = &cobra.Command{
	Use:   "reset",
	Short: "Revert every node in a topology spec to its pristine post-up state (concurrent), then re-wire /etc/hosts",
	Long: `Revert every node to the automatic "clean" checkpoint 'up' captures,
concurrently, then re-apply every node's declared 'wire:' peers (the
"clean" snapshot predates wiring, so it would otherwise be lost).

This is the fast path for re-testing "does replica-install work from a
clean cluster?" without a full 'topology down' + 'topology up':

  pilot vm-target topology reset --topology ha.yaml
  pilot vm-target run --group masters=ipa-primary --group replicas=ipa-replica ... \
    playbooks/apply/freeipa-server-replica-apply.yml -e ...
`,
	RunE: runVtTopologyReset,
}

func runVtTopologyReset(cmd *cobra.Command, args []string) error {
	spec, err := vmtarget.LoadTopologySpec(vtTopoSpecPath)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if err := runTopologyNodesConcurrently(spec, func(nm vtBackend, n vmtarget.TopologyNode) error {
		if err := nm.Reset(context.Background(), n.Name); err != nil {
			return fmt.Errorf("node %q: %w", n.Name, err)
		}
		return nil
	}); err != nil {
		return err
	}
	fmt.Fprintf(out, "✓ reset %d node(s) to %q (pristine post-boot state)\n", len(spec.Nodes), vmtarget.CleanSnapshotTag)
	return rewireTopology(spec, out)
}

// ---- test -------------------------------------------------------------

var (
	vtTopoTestPlaybook      string
	vtTopoTestVerify        []string
	vtTopoTestSkipLint      bool
	vtTopoTestSkipCheckmode bool
	vtTopoTestNoRollback    bool
	vtTopoTestEphemeral     bool
	vtTopoTestKeepOnFailure bool
	vtTopoTestVerifyTimeout int
)

var vtTopologyTestCmd = &cobra.Command{
	Use:   "test [-- <ansible extra-vars>...]",
	Short: "Run syntax, apply, verify, and idempotency against a whole topology (cluster snapshot/rollback)",
	Long: `The multi-VM equivalent of 'vm-target test': one command produces the
full actual-run evidence chain (AGENTS.md §1.2/§1.4) for a scenario that
spans several nodes — e.g. site.yml against a rendered topology inventory,
or a replica-install playbook that needs primary+replica+client at once.

Steps executed:
  1. L1 syntax check: 'ansible-playbook --syntax-check'
  2. L3 dry-run: 'ansible-playbook --check --diff' against the rendered
     topology inventory's CURRENT state (catches check-mode/fresh-host
     ordering bugs — e.g. a later gate asserting on real state that an
     earlier, correctly check-mode-gated task in a DIFFERENT playbook never
     actually created — before any node is mutated; see AGENTS.md §1.4).
     With --ephemeral this runs against genuinely fresh nodes, which is
     exactly the scenario that class of bug needs to reproduce. Use
     --skip-checkmode for a playbook that legitimately cannot run in check
     mode.
  3. Cluster snapshot: every node under one 'pre-test-<ts>' tag (concurrent)
  4. L4 apply: the playbook against the rendered grouped inventory
  5. L5 verify: 'pilot verify' once per --verify entry
  6. L6 idempotency: apply again, assert changed=0 across ALL hosts
  7. Auto-rollback: any failure after the dry-run reverts EVERY node to the
     pre-test tag and re-wires /etc/hosts (mirroring 'topology rollback')

--verify is repeatable and takes 'spec.md' or 'spec.md=<ansible-limit>',
so each spec is verified only against the group it applies to:

  pilot vm-target topology test --topology ha.yaml \
      --playbook playbooks/site.yml \
      --verify docs/verification/freeipa-server.md=ipa_masters \
      --verify docs/verification/freeipa-client.md=ipa_clients \
      -- -e stage=sandbox

--evidence-record <dir>/<change>.md writes the machine-generated part of the
actual-run evidence record (docs/actual-run-evidence.md §3) when the chain ends,
whatever the outcome: tested commit and tree (from the checkout, or
--evidence-candidate/--evidence-tree for a git archive copy), the execution
closure of the playbooks and specs with Git blob ids, the targets and rendered
inventory, every step's PLAY RECAP, the verify verdicts, and a scan of the
captured output for the secret-named values the run was given. The file is
rewritten in place for each candidate; the two sections marked (fill in) are
the operator's and survive the rewrite. On success <dir>/LATEST.md is updated.

Everything after '--' is forwarded VERBATIM to the apply AND idempotency
runs. Unlike single-VM 'test', no '-l <name>' limit is ever added: the
rendered topology inventory's groups own targeting (that is the point of
'groups:' in the topology spec).

With --ephemeral, pilot first requires every declared node name to be absent,
then provisions and wires the full topology before this test chain. A passing
run always tears those VMs down. A failing run also tears them down by default;
--keep-on-failure instead preserves the unrolled-back failed state for SSH
debugging. This mode never adopts or destroys pre-existing topology VMs.
`,
	Args: cobra.ArbitraryArgs,
	RunE: runVtTopologyTest,
}

// topoVerify is one parsed --verify entry: a spec path plus the optional
// ansible limit pattern scoping which topology group it verifies.
type topoVerify struct {
	spec  string
	limit string
}

// parseTopoVerifyArgs splits each --verify value on the first '=' into
// spec path and limit. Spec paths never contain '='; limits are plain
// ansible patterns (group, host, union).
func parseTopoVerifyArgs(raw []string) ([]topoVerify, error) {
	out := make([]topoVerify, 0, len(raw))
	for _, r := range raw {
		specPath, limit, _ := strings.Cut(r, "=")
		if specPath == "" {
			return nil, fmt.Errorf("--verify %q: empty spec path", r)
		}
		out = append(out, topoVerify{spec: specPath, limit: limit})
	}
	return out, nil
}

func runTopologySyntaxCheck(cmd *cobra.Command, sess *evidenceSession) error {
	if vtTopoTestSkipLint {
		return nil
	}
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, "=== [Step 1/6] L1 Syntax Check ===")
	if err := sess.stepStreams("L1 syntax check", out, cmd.ErrOrStderr(), func(w, ew io.Writer) error {
		return sess.runAnsible("L1 syntax check", w, ew, vtTopoTestPlaybook, "--syntax-check")
	}); err != nil {
		return fmt.Errorf("syntax check failed: %w", err)
	}
	fmt.Fprintln(out, "✓ Syntax check passed")
	return nil
}

// requireTopologyAbsent prevents --ephemeral (topology test) and --fresh
// (topology up) from adopting or later destroying a VM that existed before
// this invocation. hint says what the operator can do instead.
func requireTopologyAbsent(ctx context.Context, m vtBackend, spec *vmtarget.TopologySpec, flag, hint string) error {
	targets, err := m.List(ctx)
	if err != nil {
		return err
	}
	byName := make(map[string]vmtarget.Target, len(targets))
	for _, t := range targets {
		byName[t.Name] = t
	}
	for _, n := range spec.Nodes {
		if t, ok := byName[n.Name]; ok {
			return fmt.Errorf("%s requires node %q to be absent, but it already exists (status=%s); %s", flag, n.Name, t.Status, hint)
		}
	}
	return nil
}

// provisionEphemeralTopology returns every node successfully created by this
// invocation, whether or not another node failed, and only those. The returned
// names are the cleanup ownership boundary if another pilot process races one
// of the topology names. On failure the error is the first one in spec order.
func provisionEphemeralTopology(ctx context.Context, spec *vmtarget.TopologySpec, out io.Writer, keepOnFailure bool, serviceBootstrap *vmtarget.ServiceBootstrap) ([]string, error) {
	var outMu sync.Mutex
	printf := func(format string, a ...any) {
		outMu.Lock()
		defer outMu.Unlock()
		fmt.Fprintf(out, format, a...)
	}

	created := make([]string, len(spec.Nodes))
	errs := make([]error, len(spec.Nodes))
	var wg sync.WaitGroup
	for i, n := range spec.Nodes {
		wg.Add(1)
		go func(i int, n vmtarget.TopologyNode) {
			defer wg.Done()
			nm, err := vtTopoBackend()
			if err != nil {
				errs[i] = err
				return
			}
			opt, err := n.ToOptions()
			if err != nil {
				errs[i] = err
				return
			}
			// The CLI policy controls the whole ephemeral workflow. A
			// node-level YAML keep_on_failure cannot leak a default-cleanup run.
			opt.KeepOnFailure = keepOnFailure
			opt.Services = serviceBootstrapForNode(serviceBootstrap, spec, n)
			printf("▶ provisioning %s...\n", n.Name)
			t, err := nm.Up(ctx, opt)
			if err != nil {
				errs[i] = fmt.Errorf("node %q: %w", n.Name, err)
				return
			}
			created[i] = t.Name
			printf("✓ %s up (ip=%s)\n", t.Name, t.IP)
		}(i, n)
	}
	wg.Wait()

	// Every node is visited even after one failed: the nodes created by the
	// goroutines that did not fail are this run's too, wherever the failing
	// node sits in the spec, and the caller tears down exactly this list.
	// Returning at the first error leaked every node created after it. The
	// error returned is the first one in spec order.
	owned := make([]string, 0, len(created))
	var firstErr error
	for i := range spec.Nodes {
		if created[i] != "" {
			owned = append(owned, created[i])
		}
		if firstErr == nil && errs[i] != nil {
			firstErr = errs[i]
		}
	}
	return owned, firstErr
}

func teardownEphemeralTopology(ctx context.Context, m vtBackend, out, errOut io.Writer, names []string) error {
	var firstErr error
	for _, name := range names {
		if err := m.Down(ctx, name); err != nil {
			fmt.Fprintf(errOut, "✗ ephemeral cleanup %s: %v\n", name, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		fmt.Fprintf(out, "✓ ephemeral cleanup: %s down\n", name)
	}
	return firstErr
}

// printEphemeralDebugHints lists what to run on a topology that
// --keep-on-failure left behind. remoteFlag is vtRemoteFlagFor of the backend
// the test ran on: the teardown has to reach the same host.
func printEphemeralDebugHints(errOut io.Writer, topologyPath, remoteFlag string) {
	fmt.Fprintln(errOut, "⚠️ --keep-on-failure preserved the unrolled-back topology for debugging.")
	fmt.Fprintf(errOut, "  status    : pilot vm-target topology status%s --topology %s\n", remoteFlag, topologyPath)
	fmt.Fprintf(errOut, "  inventory : pilot vm-target topology inventory%s --topology %s\n", remoteFlag, topologyPath)
	fmt.Fprintf(errOut, "  teardown  : pilot vm-target topology down%s --topology %s\n", remoteFlag, topologyPath)
}

// topologyInventoryInputEnv supplies the Spec v2 input pilot_inventory_path,
// which aggregate rows (internal-endpoint.md C9/C10, dns.md C20) use to fan
// out over the inventory under test. The topology test writes that
// inventory to a temporary file during the run, so an operator cannot pass
// its path in advance.
const topologyInventoryInputEnv = "PILOT_INPUT_PILOT_INVENTORY_PATH"

// withTopologyInventoryInput runs fn with topologyInventoryInputEnv set to the
// absolute path of invPath, unless the operator already set it. Specs that do
// not declare pilot_inventory_path ignore the variable.
func withTopologyInventoryInput(invPath string, fn func() error) error {
	if _, set := os.LookupEnv(topologyInventoryInputEnv); set {
		return fn()
	}
	abs, err := filepath.Abs(invPath)
	if err != nil {
		return fmt.Errorf("resolve topology inventory path: %w", err)
	}
	if err := os.Setenv(topologyInventoryInputEnv, abs); err != nil {
		return fmt.Errorf("set %s: %w", topologyInventoryInputEnv, err)
	}
	defer os.Unsetenv(topologyInventoryInputEnv)
	return fn()
}

func runTopologyTestPipeline(cmd *cobra.Command, spec *vmtarget.TopologySpec, verifies []topoVerify, invPath string, args []string, rollbackOnFailure bool, sess *evidenceSession, recOutcome *string) error {
	out := cmd.OutOrStdout()
	if err := sess.prepareInventory(invPath); err != nil {
		return err
	}
	if sess != nil && sess.controller != nil {
		if err := runTopologySyntaxCheck(cmd, sess); err != nil {
			return err
		}
	}
	if sess != nil {
		// The record names every node with its groups, IP and base image; a
		// node that cannot be read is still listed by name.
		var targets []evidence.Target
		nm, merr := vtTopoBackend()
		for _, n := range spec.Nodes {
			tgt := evidence.Target{Name: n.Name, Groups: n.Groups}
			if merr == nil {
				if t, err := nm.Get(context.Background(), n.Name); err == nil {
					tgt = vtEvidenceTarget(nm, t)
					tgt.Groups = n.Groups
				}
			}
			targets = append(targets, tgt)
		}
		inv, _ := os.ReadFile(invPath)
		sess.targets(targets, string(inv))
	}

	// L3 dry-run against the topology's CURRENT state, before any node is
	// mutated. This is what catches check-mode/fresh-host ordering bugs: a
	// later gate/task (possibly in a different playbook than the one that
	// was actually changed) asserting on real state that an earlier,
	// correctly check-mode-gated task never creates during --check. With
	// --ephemeral the nodes are genuinely fresh, which is exactly the
	// scenario that class of bug needs to reproduce (see AGENTS.md §1.4).
	if !vtTopoTestSkipCheckmode {
		fmt.Fprintln(out, "=== [Step 2/6] L3 Dry-run (--check --diff) ===")
		checkArgs := append(append([]string{vtTopoTestPlaybook, "-i", invPath}, args...), "--check", "--diff")
		if err := sess.stepStreams("L3 check-mode dry-run", out, cmd.ErrOrStderr(), func(w, ew io.Writer) error {
			return sess.runAnsible("L3 check-mode dry-run", w, ew, checkArgs...)
		}); err != nil {
			return fmt.Errorf("check-mode dry-run failed: %w (see AGENTS.md §1.4 — a playbook must apply cleanly in --check mode against the topology's current state, not just for real; if this playbook is a legitimate exception, rerun with --skip-checkmode)", err)
		}
		fmt.Fprintln(out, "✓ Check-mode dry-run passed")
	}

	snapTag := fmt.Sprintf("pre-test-%d", time.Now().Unix())
	fmt.Fprintf(out, "=== [Step 3/6] Cluster snapshot: %d node(s) (tag: %s) ===\n", len(spec.Nodes), snapTag)
	if err := runTopologyNodesConcurrently(spec, func(nm vtBackend, n vmtarget.TopologyNode) error {
		if serr := nm.Snapshot(context.Background(), n.Name, snapTag); serr != nil {
			return fmt.Errorf("node %q: %w", n.Name, serr)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("failed to snapshot cluster: %w", err)
	}
	fmt.Fprintln(out, "✓ Cluster snapshot created")

	fmt.Fprintln(out, "=== [Step 4/6] L4 Apply Playbook (topology inventory) ===")
	ansibleArgs := append([]string{vtTopoTestPlaybook, "-i", invPath}, args...)
	rollbackPolicy := delivery.RollbackSnapshot
	rollback := delivery.StepFunc(func(context.Context) error {
		fmt.Fprintf(cmd.ErrOrStderr(), "❌ Test failed. Rolling back every node to %s...\n", snapTag)
		if err := sess.step("rollback", out, func(io.Writer) error {
			return runTopologyNodesConcurrently(spec, func(nm vtBackend, n vmtarget.TopologyNode) error {
				if err := nm.Rollback(context.Background(), n.Name, snapTag); err != nil {
					return fmt.Errorf("node %q: %w", n.Name, err)
				}
				return nil
			})
		}); err != nil {
			return err
		}
		if err := rewireTopology(spec, out); err != nil {
			return fmt.Errorf("re-wire after rollback: %w", err)
		}
		fmt.Fprintln(out, "✓ Rollback successful. Every node restored to pre-test state.")
		return nil
	})
	if !rollbackOnFailure {
		rollbackPolicy = delivery.RollbackNone
		rollback = nil
	}
	transaction := delivery.Transaction{
		Apply: func(context.Context) error {
			if err := sess.stepStreams("L4 apply", out, cmd.ErrOrStderr(), func(w, ew io.Writer) error {
				return sess.runAnsible("L4 apply", w, ew, ansibleArgs...)
			}); err != nil {
				return fmt.Errorf("playbook apply failed: %w", err)
			}
			fmt.Fprintln(out, "✓ Playbook apply completed")
			return nil
		},
		Verify: func(context.Context) error {
			fmt.Fprintf(out, "=== [Step 5/6] L5 Verification Specs (%d) ===\n", len(verifies))
			return sess.stepStreams("L5 verify", out, cmd.ErrOrStderr(), func(w, ew io.Writer) error {
				return withTopologyInventoryInput(invPath, func() error {
					for _, v := range verifies {
						pilotArgs := []string{"verify", v.spec, "-i", invPath, "--allow-isolated-mutation"}
						if v.limit != "" {
							pilotArgs = append(pilotArgs, "-l", v.limit)
						}
						if vtTopoTestVerifyTimeout > 0 {
							pilotArgs = append(pilotArgs, "--timeout", strconv.Itoa(vtTopoTestVerifyTimeout))
						}
						var one bytes.Buffer
						verr := sess.runVerify(io.MultiWriter(w, &one), ew, pilotArgs...)
						sess.verify(v.spec, v.limit, one.String())
						if verr != nil {
							return fmt.Errorf("verification failed (%s): %w", v.spec, verr)
						}
					}
					fmt.Fprintln(w, "✓ Verification checks passed")
					return nil
				})
			})
		},
		Idempotency: func(context.Context) error {
			fmt.Fprintln(out, "=== [Step 6/6] L6 Idempotency Check ===")
			if err := runRecordedIdempotencyStreams(sess, out, cmd.ErrOrStderr(), func(w, ew io.Writer) error {
				return sess.runAnsible("L6 idempotency", w, ew, ansibleArgs...)
			}); err != nil {
				return err
			}
			fmt.Fprintln(out, "✓ Idempotency check passed (changed=0)")
			return nil
		},
		IdempotencyPolicy: delivery.IdempotencyAlways,
		Rollback:          rollback,
		RollbackPolicy:    rollbackPolicy,
	}
	txOutcome, err := transaction.Run(context.Background())
	if recOutcome != nil {
		*recOutcome = string(txOutcome)
	}
	if err != nil {
		return fmt.Errorf("topology test transaction %s: %w", txOutcome, err)
	}
	fmt.Fprintln(out, "🎉 ALL TESTS PASSED SUCCESSFULLY!")
	return nil
}

func validateTopologyTestMode(ephemeral, keepOnFailure bool) error {
	if keepOnFailure && !ephemeral {
		return fmt.Errorf("--keep-on-failure requires --ephemeral; use --no-rollback when testing an existing topology")
	}
	return nil
}

func runVtTopologyTest(cmd *cobra.Command, args []string) (retErr error) {
	if err := validateTopologyTestMode(vtTopoTestEphemeral, vtTopoTestKeepOnFailure); err != nil {
		return err
	}
	// The pinned controller runs Ansible in a container that has no route to
	// the jump host (spec §3.2). Refused before any ssh and before the
	// evidence session builds the controller.
	if r, err := vtSelectedRemote(); err != nil {
		return err
	} else if r != nil && vtEvidenceController != "" {
		return fmt.Errorf("vm-target topology test: --evidence-controller does not support remote %q", r.ID)
	}
	spec, err := vmtarget.LoadTopologySpec(vtTopoSpecPath)
	if err != nil {
		return err
	}
	serviceBootstrap, err := resolveTopologyServiceBootstrap(cmd.Context(), spec)
	if err != nil {
		return err
	}
	verifies, err := parseTopoVerifyArgs(vtTopoTestVerify)
	if err != nil {
		return err
	}
	specs := make([]string, 0, len(verifies))
	for _, v := range verifies {
		specs = append(specs, v.spec)
	}
	sess, err := newEvidenceSession([]string{vtTopoTestPlaybook}, specs, args, vtTestEvidenceSteps, vtTopoSpecPath)
	if err != nil {
		return err
	}
	// outcome is the transaction's result once the pipeline runs; a failure
	// before it (provisioning, wiring) stays "failed", and a teardown failure
	// after a passing chain is named as such.
	outcome := "failed"
	defer func() {
		if retErr != nil && outcome == "success" {
			outcome = "cleanup_failed"
		}
		sess.finish(cmd.OutOrStdout(), cmd.ErrOrStderr(), outcome, retErr)
	}()
	m, err := vtTopoBackend()
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	out, errOut := cmd.OutOrStdout(), cmd.ErrOrStderr()

	// Syntax is intentionally first so --ephemeral does not allocate VMs for
	// a playbook that cannot parse.
	if sess == nil || sess.controller == nil {
		if err := runTopologySyntaxCheck(cmd, sess); err != nil {
			return err
		}
	}

	if !vtTopoTestEphemeral {
		inv, err := renderTopologyInventory(ctx, m, spec, vtTopoSpecPath)
		if err != nil {
			return err
		}
		invPath, cleanup, err := writeTempInventory(inv)
		if err != nil {
			return err
		}
		defer cleanup()
		if vtTopoTestNoRollback {
			fmt.Fprintln(errOut, "⚠️ Auto-rollback is disabled via --no-rollback")
		}
		return runTopologyTestPipeline(cmd, spec, verifies, invPath, args, !vtTopoTestNoRollback, sess, &outcome)
	}

	if err := requireTopologyAbsent(ctx, m, spec, "--ephemeral", "use topology test without --ephemeral or tear it down first"); err != nil {
		return err
	}
	fmt.Fprintf(out, "=== [Ephemeral setup] Provisioning %d fresh node(s) ===\n", len(spec.Nodes))
	owned, err := provisionEphemeralTopology(ctx, spec, out, vtTopoTestKeepOnFailure, serviceBootstrap)
	if err != nil {
		if vtTopoTestKeepOnFailure {
			printEphemeralDebugHints(errOut, vtTopoSpecPath, vtRemoteFlagFor(m))
			return fmt.Errorf("ephemeral topology provisioning failed: %w", err)
		}
		fmt.Fprintf(errOut, "❌ Ephemeral provisioning failed: %v. Tearing down %d created node(s)...\n", err, len(owned))
		if cerr := teardownEphemeralTopology(ctx, m, out, errOut, owned); cerr != nil {
			return fmt.Errorf("ephemeral topology provisioning failed: %w (cleanup also failed: %v)", err, cerr)
		}
		return fmt.Errorf("ephemeral topology provisioning failed: %w", err)
	}

	for _, n := range spec.Nodes {
		if len(n.Wire) == 0 {
			continue
		}
		if err := wireTargetToPeers(ctx, m, out, n.Name, n.Wire); err != nil {
			if vtTopoTestKeepOnFailure {
				printEphemeralDebugHints(errOut, vtTopoSpecPath, vtRemoteFlagFor(m))
				return fmt.Errorf("wire %q: %w", n.Name, err)
			}
			fmt.Fprintf(errOut, "❌ Ephemeral wiring failed: %v. Tearing down created node(s)...\n", err)
			if cerr := teardownEphemeralTopology(ctx, m, out, errOut, owned); cerr != nil {
				return fmt.Errorf("wire %q: %w (cleanup also failed: %v)", n.Name, err, cerr)
			}
			return fmt.Errorf("wire %q: %w", n.Name, err)
		}
	}

	inv, err := renderTopologyInventory(ctx, m, spec, vtTopoSpecPath)
	if err != nil {
		if vtTopoTestKeepOnFailure {
			printEphemeralDebugHints(errOut, vtTopoSpecPath, vtRemoteFlagFor(m))
			return err
		}
		if cerr := teardownEphemeralTopology(ctx, m, out, errOut, owned); cerr != nil {
			return fmt.Errorf("%w (ephemeral cleanup also failed: %v)", err, cerr)
		}
		return err
	}
	invPath, cleanup, err := writeTempInventory(inv)
	if err != nil {
		if vtTopoTestKeepOnFailure {
			printEphemeralDebugHints(errOut, vtTopoSpecPath, vtRemoteFlagFor(m))
			return err
		}
		if cerr := teardownEphemeralTopology(ctx, m, out, errOut, owned); cerr != nil {
			return fmt.Errorf("%w (ephemeral cleanup also failed: %v)", err, cerr)
		}
		return err
	}
	defer cleanup()

	err = runTopologyTestPipeline(cmd, spec, verifies, invPath, args, false, sess, &outcome)
	if err != nil {
		if vtTopoTestKeepOnFailure {
			printEphemeralDebugHints(errOut, vtTopoSpecPath, vtRemoteFlagFor(m))
			return err
		}
		fmt.Fprintf(errOut, "❌ Ephemeral test failed: %v. Tearing down created node(s)...\n", err)
		if cerr := teardownEphemeralTopology(ctx, m, out, errOut, owned); cerr != nil {
			return fmt.Errorf("%w (ephemeral cleanup also failed: %v)", err, cerr)
		}
		return err
	}

	fmt.Fprintln(out, "=== [Ephemeral cleanup] Test passed; tearing down created node(s) ===")
	if err := teardownEphemeralTopology(ctx, m, out, errOut, owned); err != nil {
		return fmt.Errorf("ephemeral test passed but cleanup failed: %w", err)
	}
	fmt.Fprintln(out, "✓ Ephemeral topology removed")
	return nil
}

func serviceBootstrapForNode(shared *vmtarget.ServiceBootstrap, spec *vmtarget.TopologySpec, n vmtarget.TopologyNode) *vmtarget.ServiceBootstrap {
	if shared == nil {
		return nil
	}
	out := *shared
	out.Requirements = spec.RequirementsFor(n)
	return &out
}
