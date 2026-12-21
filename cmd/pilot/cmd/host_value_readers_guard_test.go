package cmd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// G5 (issue #633, review of d3557493, findings F2/F4: the same class, §5.10): a value a
// remote edit session stored as an `!unsafe` literal is data in the file, and a reader that
// takes it out of the model (inventory.Parse, Host.AnsibleHost and friends) or out of
// `ansible-inventory --list` ({"__ansible_unsafe": ...}) and hands it to a place that
// evaluates text or writes it back without the tag washes it into a template. Every
// function of cmd/ and internal/ that reads one of those values is classified here, by what
// becomes of the value; a new reader fails the test until its author says, and a function
// that is classified "evaluated-sink" must call the one choke point of
// internal/ansibleliteral (ForEvaluation, VarForEvaluation or one of Host's *ForEvaluation).

type readerClass string

const (
	// rcEvaluatedSink: the value reaches something Ansible evaluates (an -e extra var, a
	// roster loaded with include_vars): it is taken through the choke point, which refuses
	// a template-shaped literal.
	rcEvaluatedSink readerClass = "evaluated-sink"
	// rcReLiteral: the value is copied into another file by a writer that keeps the tag
	// (a template-shaped copy is a literal whatever the trust of the session).
	rcReLiteral readerClass = "re-literal"
	// rcEditSession: an edit session changes the value in the model; it is written by
	// saveHostsWith, which applies the trust policy to what changed.
	rcEditSession readerClass = "edit-session"
	// rcModel: defines, parses or serializes the model itself, with its tag bits.
	rcModel readerClass = "model"
	// rcChokePoint: the helper everything else goes through.
	rcChokePoint readerClass = "choke-point"
	// rcFailClosed: a literal reads as unset or unusable (a type assertion to string, an
	// allowlist, a validator); nothing of it propagates.
	rcFailClosed readerClass = "fail-closed"
	// rcDisplay: shown to a person or a client, never handed on.
	rcDisplay readerClass = "display"
	// rcDial: an address or user a network or ssh client connects to; Ansible does not
	// template it.
	rcDial readerClass = "dial"
	// rcPath: a file path pilot opens.
	rcPath readerClass = "path"
	// rcLint: compared or validated, never handed on.
	rcLint readerClass = "lint"
	// rcSnapshot: copied into plan data pilot persists; it is not evaluated.
	rcSnapshot readerClass = "snapshot"
	// rcNamesOnly: reads host names, roles or keys, not a value.
	rcNamesOnly readerClass = "names-only"
	// rcNotAValue: the string is a variable NAME pilot itself sets, or a field label.
	rcNotAValue readerClass = "not-a-value"
	// rcValidated: the value reaches an evaluated sink, but only after it was held to the
	// one definition of a DNS name (validationHelpers); a template, a quote or a space
	// cannot pass. The function must call one of them.
	rcValidated readerClass = "validated"
)

type hostValueReader struct {
	class readerClass
	note  string
}

// hostValueReaders is "<file>::<function>" for every function of cmd/ and internal/ that
// reads one of the host values a literal can be stored in.
var hostValueReaders = map[string]hostValueReader{
	"internal/networkcheck/planner.go::resolveExternalOverride":                             {rcDial, "the target a network check probes (an address pilot dials), shown in the plan; HostVar text is display/dial only and is never an -e value"},
	"internal/gatewayapi/routes.go::toHostJSON":                                             {rcDisplay, "a host annotation (or an alert annotation) shown or matched, never handed to Ansible"},
	"internal/detection/engine.go::updateAlertDuration":                                     {rcDisplay, "a host annotation (or an alert annotation) shown or matched, never handed to Ansible"},
	"internal/agentcontroller/normalize.go::normalizeAlert":                                 {rcDisplay, "a host annotation (or an alert annotation) shown or matched, never handed to Ansible"},
	"internal/accessportal/policysnapshot.go::ResolveScopeAccess":                           {rcDisplay, "a host annotation (or an alert annotation) shown or matched, never handed to Ansible"},
	"cmd/pilot/cmd/portal_tui.go::portalHostListLabel":                                      {rcDisplay, "a host annotation (or an alert annotation) shown or matched, never handed to Ansible"},
	"cmd/pilot/cmd/portal_tui.go::portalHostDetail":                                         {rcDisplay, "a host annotation (or an alert annotation) shown or matched, never handed to Ansible"},
	"cmd/pilot/cmd/identity_lock_effective.go::withConnectionDefaults":                      {rcDial, "fills ansible_user/ansible_port-like connection defaults of a host pilot dials; Ansible does not template it from this copy"},
	"cmd/pilot/cmd/identity_lock_effective.go::connectionDefaults.set":                      {rcDial, "fills ansible_user/ansible_port-like connection defaults of a host pilot dials; Ansible does not template it from this copy"},
	"cmd/pilot/cmd/edit_tui_annotations.go::pushEditAnnotationValue":                        {rcEditSession, "an edit session changes the value in the model; saveHostsWith applies the trust policy"},
	"cmd/pilot/cmd/edit_tui_annotations.go::pushAnnotationsMenu":                            {rcEditSession, "an edit session changes the value in the model; saveHostsWith applies the trust policy"},
	"cmd/pilot/cmd/edit_tui_annotations.go::pushAnnotationActionMenu":                       {rcEditSession, "an edit session changes the value in the model; saveHostsWith applies the trust policy"},
	"cmd/pilot/cmd/edit_tui_annotations.go::pushAddAnnotationValue":                         {rcEditSession, "an edit session changes the value in the model; saveHostsWith applies the trust policy"},
	"cmd/pilot/cmd/edit_tui_annotations.go::pushAddAnnotation":                              {rcEditSession, "an edit session changes the value in the model; saveHostsWith applies the trust policy"},
	"cmd/pilot/cmd/edit_tui.go::pushFleetVarsMenu":                                          {rcEditSession, "an edit session changes the value in the model; saveHostsWith applies the trust policy"},
	"cmd/pilot/cmd/edit_tui.go::pushFleetVarActionMenu":                                     {rcEditSession, "an edit session changes the value in the model; saveHostsWith applies the trust policy"},
	"cmd/pilot/cmd/edit_tui.go::pushEditFleetVarValue":                                      {rcEditSession, "an edit session changes the value in the model; saveHostsWith applies the trust policy"},
	"cmd/pilot/cmd/edit_tui.go::pushAddFleetVarValue":                                       {rcEditSession, "an edit session changes the value in the model; saveHostsWith applies the trust policy"},
	"cmd/pilot/cmd/edit_tui.go::pushAddFleetVar":                                            {rcEditSession, "an edit session changes the value in the model; saveHostsWith applies the trust policy"},
	"cmd/pilot/cmd/edit_tui_groupvars.go::readFreeIPADomain":                                {rcReLiteral, "returns the domain a derived line is built from; the caller re-tags the copy (TestRegression_ADomainStoredAsATemplateShapedLiteralIsNotWashedIntoARoster)"},
	"cmd/pilot/cmd/edit_tui_groupvars.go::autofillCrossRoleHostVars":                        {rcReLiteral, "the derived group_vars line is written with derivedValuePolicy: a template-shaped copy (an address or a domain) is a literal"},
	"internal/groupvars/groupvars.go::Doc.offeredKeys":                                      {rcLint, "an editor or a completeness check over group_vars entries: keys and the literal marker are looked at; a stored value is written back by the groupvars writer with its tag"},
	"cmd/pilot/cmd/workspace_completeness.go::checkVaultCompleteness":                       {rcLint, "an editor or a completeness check over group_vars entries: keys and the literal marker are looked at; a stored value is written back by the groupvars writer with its tag"},
	"cmd/pilot/cmd/workspace_completeness.go::checkGroupVarsCompleteness":                   {rcLint, "an editor or a completeness check over group_vars entries: keys and the literal marker are looked at; a stored value is written back by the groupvars writer with its tag"},
	"cmd/pilot/cmd/mcp_edit_tools.go::inspectHandler":                                       {rcEditSession, "an editor or a completeness check over group_vars entries: keys and the literal marker are looked at; a stored value is written back by the groupvars writer with its tag"},
	"cmd/pilot/cmd/edit_tui_hostvars.go::pushHostVarsEditorScreen":                          {rcEditSession, "an editor or a completeness check over group_vars entries: keys and the literal marker are looked at; a stored value is written back by the groupvars writer with its tag"},
	"cmd/pilot/cmd/edit_tui_hostvars.go::pushForcedHostVarsPromptChain":                     {rcEditSession, "an editor or a completeness check over group_vars entries: keys and the literal marker are looked at; a stored value is written back by the groupvars writer with its tag"},
	"cmd/pilot/cmd/edit_tui_groupvars.go::pushGroupVarsEditorScreen":                        {rcEditSession, "an editor or a completeness check over group_vars entries: keys and the literal marker are looked at; a stored value is written back by the groupvars writer with its tag"},
	"cmd/pilot/cmd/edit_tui_groupvars.go::persistAutoHostVarToGroupVars":                    {rcEditSession, "an editor or a completeness check over group_vars entries: keys and the literal marker are looked at; a stored value is written back by the groupvars writer with its tag"},
	"cmd/pilot/cmd/edit_tui_groupvars.go::groupVarsKeyAlreadyConfigured":                    {rcEditSession, "an editor or a completeness check over group_vars entries: keys and the literal marker are looked at; a stored value is written back by the groupvars writer with its tag"},
	"cmd/pilot/cmd/edit_workspace_backup.go::rosterShapedStructure":                         {rcNamesOnly, "looks at key names"},
	"cmd/pilot/cmd/edit_tui_vault.go::looksLikeRoster":                                      {rcNamesOnly, "looks at key names"},
	"internal/inventory/nfs_bootstrap.go::FillFreeIPAAdminPassword":                         {rcNotAValue, "reads the key list of a vault document; the password itself is written, never read into an argument"},
	"internal/inventory/roster.go::freeIPAName":                                             {rcChokePoint, "the one place both FreeIPA group_vars names are checked: ForEvaluation and the DNS-name definition shared with the decommission provider"},
	"internal/inventory/roster.go::FreeIPAServerFQDN":                                       {rcValidated, "same as FreeIPADomain for freeipa_server_fqdn"},
	"internal/inventory/roster.go::FreeIPADomain":                                           {rcValidated, "the domain pilot copies into a roster name or a group_vars line: read from the yaml.Node (tag kept), taken through ansibleliteral.ForEvaluation (a template-shaped literal is refused with RefusedLiteral) and held to CanonicalDomain"},
	"internal/evidence/closure.go::ComputeClosure":                                          {rcNamesOnly, "computes which files a run reads; it hashes files and reads no host value into a command"},
	"internal/diagnose/dns_architecture.go::BuildDNSArchitectureModelLeavingOut":            {rcDisplay, "freeipa_domain feeds a diagnosis model shown to the operator, never an -e value"},
	"cmd/pilot/cmd/gateway_scope.go::resolveGatewayScopeHosts":                              {rcFailClosed, "ipa_client_fqdn is read with .(string) and validGatewayScopeIdentity: a wrapped literal is not a string and is refused as malformed"},
	"cmd/pilot/cmd/mcp_edit_groupvars.go::buildInspectGroupVars":                            {rcDisplay, "lists group_vars entries for the client (names and the literal marker), never handed on"},
	"cmd/pilot/cmd/edit_tui_internal_endpoints.go::pushInternalEndpointSuggestMenu":         {rcNamesOnly, "reads group names from ansible-inventory, never a host value"},
	"cmd/pilot/cmd/edit_tui_alertmanager.go::readAlertmanagerGroupVars":                     {rcFailClosed, "two keys read with .(string)/ToLower: a wrapped literal is not a string and reads as unset; only a boolean (hasConfig) and a mode word are kept"},
	"cmd/pilot/cmd/deploy.go::autoFillFreeIPAClientHostsIntoRoster":                         {rcPath, ""},
	"cmd/pilot/cmd/deploy.go::autoFillFreeIPARosterFile":                                    {rcFailClosed, "reads a roster PATH with .(string): a wrapped literal is not a string and reads as unset, so it is never put into the -e freeipa_roster_file it emits"},
	"cmd/pilot/cmd/deploy.go::fqdnForGroupHost":                                             {rcEvaluatedSink, "the freeipa_domain it appends goes into an -e value: VarForEvaluation, and a refused domain keeps the plain address"},
	"cmd/pilot/cmd/deploy.go::parseGroupHostFromInventoryList":                              {rcEvaluatedSink, "the address becomes -e <var>=<host>: VarForEvaluation (F2)"},
	"cmd/pilot/cmd/deploy.go::resolveRosterAutoFillValue":                                   {rcFailClosed, "same .(string) read as autoFillFreeIPARosterFile"},
	"cmd/pilot/cmd/deploy.go::rosterCandidatePath":                                          {rcFailClosed, "same .(string) read as autoFillFreeIPARosterFile"},
	"cmd/pilot/cmd/deploy_completeness.go::ensureFreeIPARostersCurrentSnapshot":             {rcPath, ""},
	"cmd/pilot/cmd/deploy_completeness.go::validateDeploymentCompletenessSnapshot":          {rcLint, ""},
	"cmd/pilot/cmd/deploy_completeness.go::warnFreeIPARosterAdminDrift":                     {rcPath, ""},
	"cmd/pilot/cmd/deploy_dependency_plan.go::completeDependencyBindingVars":                {rcEvaluatedSink, "the provider address becomes -e <input>=<address>: VarForEvaluation (F2)"},
	"cmd/pilot/cmd/deploy_roster_references.go::precheckRosterReferences":                   {rcLint, ""},
	"cmd/pilot/cmd/deploy_topology_graph.go::expandIfSimplifiedHosts":                       {rcModel, ""},
	"cmd/pilot/cmd/edit.go::hostSummary":                                                    {rcDisplay, ""},
	"cmd/pilot/cmd/edit_actions_registry.go::editActionRegistry":                            {rcNotAValue, ""},
	"cmd/pilot/cmd/edit_automation_driver.go::automationDriver.setHostField":                {rcNotAValue, ""},
	"cmd/pilot/cmd/edit_literal.go::saveHostsWith":                                          {rcModel, ""},
	"cmd/pilot/cmd/edit_tui.go::autofixNFSRosterEntry":                                      {rcValidated, "the domain and the host name go through nfsRosterFQDN (inventory.FreeIPADomain keeps the tag and refuses a template-shaped literal; the composed name must be a DNS name) before the roster is opened; a refusal returns a banner and leaves the roster alone"},
	"cmd/pilot/cmd/edit_tui.go::hostMenuItems":                                              {rcDisplay, ""},
	"cmd/pilot/cmd/edit_tui.go::pushAddExtraVar":                                            {rcEditSession, ""},
	"cmd/pilot/cmd/edit_tui.go::pushAddExtraVarValue":                                       {rcEditSession, ""},
	"cmd/pilot/cmd/edit_tui.go::pushEditExtraVarValue":                                      {rcEditSession, ""},
	"cmd/pilot/cmd/edit_tui.go::pushExtraVarActionMenu":                                     {rcEditSession, ""},
	"cmd/pilot/cmd/edit_tui.go::pushExtraVarsMenu":                                          {rcDisplay, ""},
	"cmd/pilot/cmd/edit_tui.go::pushLoadOrInitHosts":                                        {rcModel, ""},
	"cmd/pilot/cmd/edit_tui.go::pushNFSRoleBootstrap":                                       {rcPath, ""},
	"cmd/pilot/cmd/edit_tui_dns.go::loadDNSHostvars":                                        {rcLint, ""},
	"cmd/pilot/cmd/edit_tui_dns.go::loadHostsFileForDNS":                                    {rcLint, ""},
	"cmd/pilot/cmd/edit_tui_freeipa_client.go::pushAnsibleHostFieldEdit":                    {rcEditSession, ""},
	"cmd/pilot/cmd/edit_tui_freeipa_client.go::pushFreeipaClientDNSReplaceConfirm":          {rcEditSession, ""},
	"cmd/pilot/cmd/edit_tui_groupvars.go::resolveSingleRoleHost":                            {rcReLiteral, "the address is copied into a group_vars line by autofillCrossRoleHostVars with derivedValuePolicy (a template-shaped copy is a literal)"},
	"cmd/pilot/cmd/edit_tui_groupvars.go::resolveSingleRoleHostEntry":                       {rcReLiteral, "see resolveSingleRoleHost"},
	"cmd/pilot/cmd/edit_tui_groupvars.go::tryLoadHostsFile":                                 {rcReLiteral, "loads the hosts file for resolveSingleRoleHost"},
	"cmd/pilot/cmd/edit_tui_hostvars.go::missingHostVarsKeys":                               {rcLint, ""},
	"cmd/pilot/cmd/edit_tui_internal_endpoints.go::loadIEPHostvars":                         {rcLint, ""},
	"cmd/pilot/cmd/edit_tui_roster_hosts.go::rosterHostChoices":                             {rcNamesOnly, ""},
	"cmd/pilot/cmd/edit_tui_vault.go::backfillVaultSkeletonKeys":                            {rcNamesOnly, ""},
	"cmd/pilot/cmd/edit_tui_vault_roster_sync.go::referencedRosterFiles":                    {rcPath, "the strings are files pilot opens and locks (never an -e value); a literal reads as a path text and fails to open"},
	"cmd/pilot/cmd/edit_workspace_plan.go::collectWorkspaceValidation":                      {rcLint, ""},
	"cmd/pilot/cmd/host_decommission.go::buildHostDecommissionProviders":                    {rcEvaluatedSink, "ipa_client_fqdn and freeipa_roster_file go into the provider's -e JSON: Host.ExtraForEvaluation (a template-shaped literal is refused with RefusedLiteral) and providers.CanonicalFreeIPAFQDN (a non-canonical value is refused without repeating it)"},
	"cmd/pilot/cmd/host_decommission_stage.go::loadHostDecommissionStageScope":              {rcNamesOnly, ""},
	"cmd/pilot/cmd/inventory.go::autoRegenerateInventoryFromHosts":                          {rcModel, ""},
	"cmd/pilot/cmd/inventory.go::writeMissingNFSRosterEntries":                              {rcValidated, "nfsRosterFQDN is called before any roster open or schema upgrade; a refusal is printed and the host skipped"},
	"cmd/pilot/cmd/mcp_diagnose_evidence.go::collectDiagnoseIdentities":                     {rcDisplay, ""},
	"cmd/pilot/cmd/mcp_diagnose_raw_remote.go::rawInventoryResolver.ResolveHost":            {rcDial, ""},
	"cmd/pilot/cmd/mcp_diagnose_raw_remote.go::rawStringVar":                                {rcDial, ""},
	"cmd/pilot/cmd/mcp_diagnose_tools.go::discoverRosterFilePath":                           {rcFailClosed, ".(string) read: a wrapped literal reads as no roster, and rosterTemplateLiteralNote says why"},
	"cmd/pilot/cmd/mcp_diagnose_tools.go::rosterTemplateLiteralNote":                        {rcDisplay, ""},
	"cmd/pilot/cmd/mcp_edit_resources.go::buildInspectDNSZones":                             {rcDisplay, ""},
	"cmd/pilot/cmd/mcp_edit_resources.go::buildInspectHosts":                                {rcDisplay, ""},
	"cmd/pilot/cmd/mcp_edit_resources.go::buildInspectInternalEndpoints":                    {rcDisplay, ""},
	"cmd/pilot/cmd/minimal_workspace.go::prepareMinimalWorkspace":                           {rcModel, ""},
	"cmd/pilot/cmd/prometheus_annotation_labels.go::workspaceAnnotationKeys":                {rcNamesOnly, ""},
	"cmd/pilot/cmd/reconcile_golang.go::golangPreflightFor":                                 {rcFailClosed, ".(string) read: a wrapped literal reads as unset, with MissingNote in the message"},
	"cmd/pilot/cmd/reconcile_golang.go::inventoryCurrentWithHosts":                          {rcModel, ""},
	"cmd/pilot/cmd/workspace_completeness.go::checkInternalEndpointCompleteness":            {rcLint, ""},
	"cmd/pilot/cmd/workspace_completeness.go::checkRosterCompleteness":                      {rcPath, ""},
	"cmd/pilot/cmd/workspace_completeness.go::checkWorkspaceCompleteness":                   {rcLint, ""},
	"internal/accessgrants/drift.go::DriftProbe":                                            {rcNotAValue, ""},
	"internal/availability/probe.go::ResolveEndpoint":                                       {rcDial, ""},
	"internal/availability/probe.go::ResolveRuntimeHost":                                    {rcDial, ""},
	"internal/configpolicy/secrets.go::Policy.SensitiveKey":                                 {rcNotAValue, ""},
	"internal/decommission/execute.go::collectVerifications":                                {rcSnapshot, "see planFQDN"},
	"internal/decommission/finalizer.go::loadHostsFile":                                     {rcModel, ""},
	"internal/decommission/identity.go::bindPreviousRetirement":                             {rcValidated, "the persisted identity is held to providers.CanonicalFreeIPAFQDN before it is bound to a run"},
	"internal/decommission/identity.go::planFQDN":                                           {rcSnapshot, "plan data carries no tag bits; the identity is the inventory name (a plain name, CheckNames) and the address only a last-resort fallback for an empty name"},
	"internal/decommission/identity.go::retainPlanFQDN":                                     {rcSnapshot, "see planFQDN"},
	"internal/decommission/planner.go::PlanHost":                                            {rcSnapshot, ""},
	"internal/decommission/planner.go::canonicalHostSnapshot":                               {rcSnapshot, ""},
	"internal/decommission/planner.go::canonicalInventoryHash":                              {rcSnapshot, ""},
	"internal/decommission/planner.go::providerFQDN":                                        {rcEvaluatedSink, "the host NAME is the identity; the address is only a fallback for an empty name and goes through AnsibleHostForEvaluation"},
	"internal/decommission/planner.go::snapshotHost":                                        {rcSnapshot, ""},
	"internal/decommission/references.go::discoverRosterFileFromHosts":                      {rcEvaluatedSink, "the first host with a freeipa_roster_file decides, taken through ExtraForEvaluation: a literal is refused, never skipped in favour of the next host (D-d)"},
	"internal/decommission/references.go::rosterPathFor":                                    {rcEvaluatedSink, "the roster path becomes -e freeipa_roster_file=: Host.ExtraForEvaluation, the refusal is returned (RosterPathFor returns an error)"},
	"internal/decommission/store.go::EncodePlanJSON":                                        {rcSnapshot, ""},
	"internal/delivery/preflight.go::validateInputType":                                     {rcLint, ""},
	"internal/diagnose/ansible_noise.go::AnsibleAutomationUsers":                            {rcDisplay, ""},
	"internal/diagnose/dns_architecture.go::buildProviderPool":                              {rcDisplay, ""},
	"internal/diagnose/dns_architecture.go::buildResolver":                                  {rcDisplay, ""},
	"internal/diagnose/dns_architecture.go::tierAddr":                                       {rcDisplay, ""},
	"internal/evidence/controller.go::Controller.PrepareInventory":                          {rcFailClosed, "a strict allowlist of each var: a wrapped literal is not the string it needs and the inventory is unsupported"},
	"internal/freeipa/capabilities.go::ProbeCapabilities":                                   {rcNotAValue, ""},
	"internal/freeipa/probe.go::runEverAppliedProbe":                                        {rcNotAValue, ""},
	"internal/inventory/freeipa_dns_manifest.go::resolveRecordValues":                       {rcLint, ""},
	"internal/inventory/freeipa_dns_validate.go::checkDNSTargetResolution":                  {rcLint, ""},
	"internal/inventory/internal_endpoint_manifest.go::resolveTargetLike":                   {rcLint, ""},
	"internal/inventory/inventory.go::Generate":                                             {rcModel, ""},
	"internal/inventory/inventory.go::Lint":                                                 {rcLint, ""},
	"internal/inventory/inventory.go::Parse":                                                {rcModel, ""},
	"internal/inventory/inventory.go::deriveFreeIPAReplicaRosterSource":                     {rcModel, ""},
	"internal/inventory/literal.go::CheckNames":                                             {rcModel, ""},
	"internal/inventory/literal.go::Host.AnsibleHostForEvaluation":                          {rcChokePoint, ""},
	"internal/inventory/literal.go::Host.AnsibleUserForEvaluation":                          {rcChokePoint, ""},
	"internal/inventory/literal.go::Host.ExtraForEvaluation":                                {rcChokePoint, ""},
	"internal/inventory/literal.go::Host.SSHKeyFileForEvaluation":                           {rcChokePoint, ""},
	"internal/inventory/literal.go::HostsFile.slots":                                        {rcModel, ""},
	"internal/inventory/render.go::Render":                                                  {rcModel, ""},
	"internal/inventory/roster_freeipa_client_autofill.go::missingFreeIPAClientRosterHosts": {rcEvaluatedSink, "the address becomes a roster ip_address that include_vars evaluates: AnsibleHostForEvaluation (F4)"},
	"internal/inventory/ssh_recording.go::lintSSHRecording":                                 {rcLint, ""},
	"internal/mcpremote/validate.go::CheckHostsEnv":                                         {rcNamesOnly, ""},
	"internal/networkcheck/inventory.go::ResolvedInventory.HostAddr":                        {rcDial, ""},
	"internal/networkcheck/inventory.go::ResolvedInventory.HostVar":                         {rcDial, ""},
	"internal/outbound/projection.go::buildInventoryHosts":                                  {rcDisplay, ""},
	"internal/outbound/projection_roster.go::ResolveRosterSource":                           {rcFailClosed, ".(string) read of a roster path"},
	"internal/sshdial/hostvars.go::TargetFromHostVars":                                      {rcDial, ""},
}

// evaluationHelpers are the names whose call makes a function an honest evaluated-sink.
var evaluationHelpers = map[string]bool{
	"ForEvaluation": true, "VarForEvaluation": true, "AnsibleHostForEvaluation": true,
	"AnsibleUserForEvaluation": true, "SSHKeyFileForEvaluation": true, "ExtraForEvaluation": true,
}

var (
	readerFields = map[string]bool{"AnsibleHost": true, "AnsibleUser": true, "SSHKeyFile": true, "Extra": true,
		"Vars": true, "Annotations": true,
		"AnsibleHostForEvaluation": true, "AnsibleUserForEvaluation": true, "SSHKeyFileForEvaluation": true, "ExtraForEvaluation": true}
	// rawHostFields are the Host fields that carry a value with no tag bit: a read of one
	// (and of Extra[...]) is a raw read of a value that may have been stored as a literal.
	rawHostFields = map[string]bool{"AnsibleHost": true, "AnsibleUser": true, "SSHKeyFile": true}
	// workspaceMarkers are the string literals (exactly, as a path element) that say a function
	// names a workspace file Ansible also loads: hosts.yml, group_vars, host_vars, a manifest.
	workspaceMarkers     = []string{"hosts.yml", "group_vars", "host_vars", "freeipa.yml", "ipa-identity", "roster", "internal-endpoints", "freeipa-dns", "manifest"}
	readerLiteralHelpers = map[string]bool{"StringVar": true, "PlainValue": true, "Unwrap": true, "VarForEvaluation": true,
		"ForEvaluation": true, "IsTemplateLiteral": true, "MissingNote": true}
	// readerKeyNames are the keys a reader of an `ansible-inventory` hostvars map or a vars
	// file asks for by name: the connection fields and the values pilot builds an extra var,
	// a roster entry or an identity from.
	readerKeyNames = map[string]bool{"ansible_host": true, "ansible_user": true, "ansible_ssh_private_key_file": true, "freeipa_roster_file": true,
		"freeipa_domain": true, "freeipa_server_fqdn": true, "ipa_client_fqdn": true}
)

// readerFacts is what the scan learns about one function: the triggers it contains (hits),
// and the facts the class rules read.
type readerFacts struct {
	hits map[string]bool
	// calls is the simple names of everything the function calls.
	calls map[string]bool
	// rawRead: it reads a Host value that has no tag bit (.AnsibleHost, .AnsibleUser,
	// .SSHKeyFile, or an index of .Extra/.Annotations/.Vars).
	rawRead bool
	// returnsString: a result of the signature is a string, a slice or a map of them: a
	// function that returns a raw host value hands it to a caller the guard does not see.
	returnsString bool
	// buildsExtraArg: it spells an `-e` argument or a `key=` prefix it concatenates a value to.
	buildsExtraArg bool
}

// sourcePrimitiveCalls are the calls that decode a YAML file into something that has dropped
// the `!unsafe` tag unless the node tree is kept.
func isDecodeCall(x *ast.CallExpr) bool {
	if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "yaml" && (sel.Sel.Name == "Unmarshal" || sel.Sel.Name == "NewDecoder") {
			return true
		}
		return sel.Sel.Name == "Decode"
	}
	return false
}

func calleeName(x *ast.CallExpr) string {
	switch f := x.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// hostValueReadersIn returns, for every function of the given sources (name -> text) or of
// the cmd/ and internal/ trees under root when src is nil, what it reads and what it does
// with it. The triggers are the SOURCE PRIMITIVES of a host value, not the places the review
// of d3557493 happened to find one: a Host field or an index of one, a groupvars Entries()
// value, a key of an `ansible-inventory` hostvars map, and every function that decodes a
// workspace YAML file (a string literal naming hosts.yml, group_vars, host_vars, a roster or
// a manifest, and a yaml decode) or calls one that does (issue #633, review of b640cd2c:
// nfsBootstrapDomain and FreeIPADomain read a value out of group_vars with yaml.Unmarshal
// and were in no table because the scan only looked at Host field selectors).
func hostValueReadersIn(t *testing.T, root string, src map[string]string) map[string]*readerFacts {
	t.Helper()
	type fnInfo struct {
		rel, name, short  string
		facts             *readerFacts
		decodes, hasLit   bool
		readsFile         bool
		resultsAreStrings bool
	}
	var fns []*fnInfo
	scan := func(rel string, f *ast.File) {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				switch rt := fd.Recv.List[0].Type.(type) {
				case *ast.StarExpr:
					if id, ok := rt.X.(*ast.Ident); ok {
						name = id.Name + "." + name
					}
				case *ast.Ident:
					name = rt.Name + "." + name
				}
			}
			fi := &fnInfo{rel: rel, name: name, short: fd.Name.Name, facts: &readerFacts{hits: map[string]bool{}, calls: map[string]bool{}}}
			if fd.Type.Results != nil {
				for _, r := range fd.Type.Results.List {
					switch rt := r.Type.(type) {
					case *ast.Ident:
						if rt.Name == "string" {
							fi.facts.returnsString = true
						}
					case *ast.ArrayType:
						if id, ok := rt.Elt.(*ast.Ident); ok && id.Name == "string" {
							fi.facts.returnsString = true
						}
					case *ast.MapType:
						if id, ok := rt.Value.(*ast.Ident); ok && id.Name == "string" {
							fi.facts.returnsString = true
						}
					}
				}
			}
			hits := fi.facts.hits
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					if readerFields[x.Sel.Name] {
						hits["."+x.Sel.Name] = true
					}
					if rawHostFields[x.Sel.Name] {
						fi.facts.rawRead = true
					}
					if id, ok := x.X.(*ast.Ident); ok {
						if id.Name == "inventory" && x.Sel.Name == "Parse" {
							hits["inventory.Parse"] = true
						}
						if id.Name == "ansibleliteral" && readerLiteralHelpers[x.Sel.Name] {
							hits["ansibleliteral."+x.Sel.Name] = true
						}
					}
				case *ast.IndexExpr:
					if sel, ok := x.X.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Extra" || sel.Sel.Name == "Annotations" || sel.Sel.Name == "Vars") {
						fi.facts.rawRead = true
					}
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "Parse" && strings.HasPrefix(rel, "internal/inventory/") {
						hits["Parse"] = true
					}
					if c := calleeName(x); c != "" {
						fi.facts.calls[c] = true
						if c == "Entries" {
							hits[".Entries()"] = true
						}
						if c == "HostVar" {
							hits[".HostVar()"] = true // networkcheck.ResolvedInventory.HostVar: display / dial text only
							fi.facts.rawRead = true
						}
						if c == "ReadFile" || c == "readSecretSourceFile" || c == "Open" {
							fi.readsFile = true
						}
					}
					if isDecodeCall(x) {
						fi.decodes = true
					}
				case *ast.BinaryExpr:
					if lit, ok := x.X.(*ast.BasicLit); ok && x.Op == token.ADD && lit.Kind == token.STRING &&
						regexp.MustCompile(`^"[A-Za-z_]+="$`).MatchString(lit.Value) {
						fi.facts.buildsExtraArg = true
					}
				case *ast.BasicLit:
					if x.Kind == token.STRING {
						for k := range readerKeyNames {
							if x.Value == `"`+k+`"` {
								hits[`"`+k+`"`] = true
							}
						}
						if x.Value == `"-e"` {
							fi.facts.buildsExtraArg = true
						}
						for _, m := range workspaceMarkers {
							if x.Value == `"`+m+`"` {
								fi.hasLit = true
							}
						}
					}
				}
				return true
			})
			fns = append(fns, fi)
		}
	}
	fset := token.NewFileSet()
	if src != nil {
		for name, text := range src {
			f, err := parser.ParseFile(fset, name, text, 0)
			if err != nil {
				t.Fatal(err)
			}
			scan(name, f)
		}
	} else {
		for _, d := range []string{"cmd", "internal"} {
			err := filepath.Walk(filepath.Join(root, d), func(p string, fi os.FileInfo, err error) error {
				if err != nil || fi.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
					return err
				}
				rel, _ := filepath.Rel(root, p)
				rel = filepath.ToSlash(rel)
				if strings.HasPrefix(rel, "internal/ansibleliteral/") {
					return nil // the choke point itself
				}
				f, perr := parser.ParseFile(fset, p, nil, 0)
				if perr != nil {
					return perr
				}
				scan(rel, f)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	// A function that reads a file and decodes it is a YAML file reader: its callers, and
	// the function itself when it names a workspace file, are readers of a workspace value.
	fileReaders := map[string]bool{}
	for _, fi := range fns {
		if fi.decodes && fi.readsFile {
			fileReaders[fi.short] = true
		}
	}
	sourceFns := map[string]bool{}
	for _, fi := range fns {
		decodes := fi.decodes
		for c := range fi.facts.calls {
			if fileReaders[c] {
				decodes = true
			}
		}
		if decodes && fi.hasLit {
			fi.facts.hits["yaml-source"] = true
			sourceFns[fi.short] = true
		}
	}
	_ = sourceFns
	out := map[string]*readerFacts{}
	for _, fi := range fns {
		if len(fi.facts.hits) > 0 {
			out[fi.rel+"::"+fi.name] = fi.facts
		}
	}
	return out
}

// validationHelpers are the calls that hold a value to the one definition of a DNS name
// (ansibleliteral.CanonicalFQDN/CanonicalDomain, through inventory.RosterHostFQDN, the
// FreeIPADomain reader and the decommission provider's check) before it reaches an
// evaluated sink. A function classified rcValidated must call one.
var validationHelpers = map[string]bool{
	"RosterHostFQDN": true, "nfsRosterFQDN": true, "CanonicalFreeIPAFQDN": true, "CanonicalFQDN": true,
	"CanonicalDomain": true, "FreeIPADomain": true, "FreeIPAServerFQDN": true, "freeIPAName": true,
}

// evaluatedSinkCalls are the calls that hand a value to Ansible (an `-e` argument list, a
// provider that builds one, a roster writer): a function whose class says "the value is not
// handed on" must not call one.
var evaluatedSinkCalls = map[string]bool{
	"hostDecommissionFreeIPAExtraArgs": true, "NewFreeIPAClientProvider": true,
	"AppendMissingNFSServerStub": true, "WriteMinimalNFSServerRoster": true,
}

// classesThatDoNotHandOnAValue are the classes whose claim is that the host value a function
// reads is never given to something Ansible evaluates; the scan checks the claim.
var classesThatDoNotHandOnAValue = map[readerClass]bool{
	rcFailClosed: true, rcPath: true, rcNamesOnly: true, rcNotAValue: true,
	rcDisplay: true, rcDial: true, rcLint: true, rcSnapshot: true,
}

// readerProblems is what is wrong with the table for the readers found.
func readerProblems(table map[string]hostValueReader, found map[string]*readerFacts) []string {
	var problems []string
	for key, facts := range found {
		entry, ok := table[key]
		if !ok {
			var hs []string
			for h := range facts.hits {
				hs = append(hs, h)
			}
			sort.Strings(hs)
			problems = append(problems, key+" reads a host value ("+strings.Join(hs, " ")+") and is not classified: say what becomes of the value (hostValueReaders)")
			continue
		}
		if entry.class == rcEvaluatedSink || entry.class == rcChokePoint {
			calls := false
			for h := range facts.hits {
				if evaluationHelpers[strings.TrimPrefix(strings.TrimPrefix(h, "ansibleliteral."), ".")] {
					calls = true
				}
			}
			if !calls {
				problems = append(problems, key+" is classified "+string(entry.class)+" but does not call the evaluation choke point (ForEvaluation, VarForEvaluation, Host.*ForEvaluation)")
			}
		}
		if entry.class == rcEvaluatedSink && entry.note == "" {
			problems = append(problems, key+" is an evaluated-sink without a note saying what it hands on")
		}
		if entry.class == rcValidated {
			calls := false
			for c := range facts.calls {
				if validationHelpers[c] {
					calls = true
				}
			}
			if !calls {
				problems = append(problems, key+" is classified validated but calls none of the DNS-name validators (RosterHostFQDN, nfsRosterFQDN, CanonicalFreeIPAFQDN, CanonicalFQDN, CanonicalDomain, FreeIPADomain)")
			}
			if entry.note == "" {
				problems = append(problems, key+" is validated without a note saying what it validates")
			}
		}
		if classesThatDoNotHandOnAValue[entry.class] {
			// The class claims the value stays here: the scan checks what it can see.
			if facts.buildsExtraArg && facts.rawRead {
				problems = append(problems, key+" is classified "+string(entry.class)+" but reads a raw host value and spells an `-e` argument: classify it evaluated-sink and take the value through ForEvaluation")
			}
			for c := range facts.calls {
				if evaluatedSinkCalls[c] {
					problems = append(problems, key+" is classified "+string(entry.class)+" but calls "+c+", which hands a value to Ansible: classify it evaluated-sink or validated")
				}
			}
		}
		if (entry.class == rcFailClosed || entry.class == rcNamesOnly || entry.class == rcNotAValue) && facts.rawRead {
			problems = append(problems, key+" is classified "+string(entry.class)+" but reads a raw host value (.AnsibleHost, .AnsibleUser, .SSHKeyFile or an index of .Extra): a literal reads as plain text there, so it is not fail-closed; use ForEvaluation or classify what the value reaches")
		}
		if entry.class == rcPath && facts.rawRead && facts.returnsString && entry.note == "" {
			problems = append(problems, key+" is classified path but reads a raw host value and returns a string: its callers get the text with no tag (an `-e freeipa_roster_file=` among them): take it through ExtraForEvaluation and classify it evaluated-sink, or write in the note that it is only a path pilot opens")
		}
	}
	for key := range table {
		if _, ok := found[key]; !ok {
			problems = append(problems, key+" is in hostValueReaders but no longer reads a host value: remove the entry")
		}
	}
	sort.Strings(problems)
	return problems
}

// TestRegression_EveryReaderOfAHostValueIsClassified (G5): see the top of this file.
func TestRegression_EveryReaderOfAHostValueIsClassified(t *testing.T) {
	found := hostValueReadersIn(t, repoRootForTest(t), nil)
	if len(found) < 80 {
		t.Fatalf("only %d readers found: the scan does not see the real tree", len(found))
	}
	if problems := readerProblems(hostValueReaders, found); len(problems) > 0 {
		t.Fatalf("the classification of the readers of host values (host_value_readers_guard_test.go) is out of date:\n  %s", strings.Join(problems, "\n  "))
	}
	classes := map[readerClass]int{}
	for _, e := range hostValueReaders {
		classes[e.class]++
	}
	for _, c := range []readerClass{rcEvaluatedSink, rcReLiteral, rcFailClosed, rcDial, rcDisplay, rcValidated} {
		if classes[c] == 0 {
			t.Errorf("no reader is classified %s: the table is not describing the tree", c)
		}
	}
}

func TestHostValueReaderGuardFires(t *testing.T) {
	src := map[string]string{
		"cmd/x/new.go": `package x
import "github.com/kjelly/pilot/internal/inventory"
func brandNew(h inventory.Host) string { return h.AnsibleHost }
func viaList(v map[string]any) any { return v["ansible_host"] }
func parses(b []byte) { inventory.Parse(b) }
func washes(h inventory.Host) string { return h.AnsibleUser }
func clean() {}
`,
		"cmd/x/source.go": `package x
import ("os"; "path/filepath"; "go.yaml.in/yaml/v3")
func readMap(path string) (map[string]any, error) {
	data, _ := os.ReadFile(path)
	var m map[string]any
	return m, yaml.Unmarshal(data, &m)
}
func domainOf(dir string) string {
	m, _ := readMap(filepath.Join(dir, "group_vars", "freeipa.yml"))
	s, _ := m["freeipa_domain"].(string)
	return s
}
func harmless(dir string) string { return filepath.Join(dir, "x") }
func entries(doc interface{ Entries() []int }) int { return len(doc.Entries()) }
`,
		"cmd/x/sinks.go": `package x
import "github.com/kjelly/pilot/internal/inventory"
func failClosedRaw(h inventory.Host) string { return h.Extra["ipa_client_fqdn"] }
func pathReturnsRaw(h inventory.Host) string { return h.Extra["freeipa_roster_file"] }
func displayBuildsE(h inventory.Host) []string { return []string{"-e", "k=" + h.AnsibleHost} }
func displayBuildsKey(h inventory.Host) string { return "k=" + h.AnsibleHost }
func callsSink(h inventory.Host) { _ = h.AnsibleHost; NewFreeIPAClientProvider() }
func NewFreeIPAClientProvider() {}
func validatesFirst(h inventory.Host) string { RosterHostFQDN(); return h.AnsibleHost }
func RosterHostFQDN() {}
func doesNotValidate(h inventory.Host) string { return h.AnsibleHost }
func hostVarBuilds(ri interface{ HostVar(a, b string) (string, bool) }) string {
	v, _ := ri.HostVar("h", "x")
	return "k=" + v
}
`,
	}
	found := hostValueReadersIn(t, "", src)
	for _, want := range []string{"cmd/x/new.go::brandNew", "cmd/x/new.go::viaList", "cmd/x/new.go::parses", "cmd/x/new.go::washes",
		"cmd/x/source.go::domainOf", "cmd/x/source.go::entries"} {
		if found[want] == nil {
			t.Fatalf("the scan did not find %s: %v", want, found)
		}
	}
	for _, clean := range []string{"cmd/x/new.go::clean", "cmd/x/source.go::harmless"} {
		if found[clean] != nil {
			t.Fatalf("the scan flagged %s, which reads nothing", clean)
		}
	}
	if !found["cmd/x/source.go::domainOf"].hits["yaml-source"] {
		t.Fatalf("a function that reads group_vars through a YAML decode is not a yaml source: %v", found)
	}
	table := map[string]hostValueReader{
		"cmd/x/new.go::brandNew":           {rcDisplay, ""},
		"cmd/x/new.go::viaList":            {rcEvaluatedSink, "claims to be an evaluated sink"},
		"cmd/x/new.go::parses":             {rcModel, ""},
		"cmd/x/gone.go::removed":           {rcDisplay, ""},
		"cmd/x/sinks.go::failClosedRaw":    {rcFailClosed, ""},
		"cmd/x/sinks.go::pathReturnsRaw":   {rcPath, ""},
		"cmd/x/sinks.go::displayBuildsE":   {rcDisplay, ""},
		"cmd/x/sinks.go::displayBuildsKey": {rcDisplay, ""},
		"cmd/x/sinks.go::callsSink":        {rcDial, ""},
		"cmd/x/sinks.go::validatesFirst":   {rcValidated, "validates the name"},
		"cmd/x/sinks.go::doesNotValidate":  {rcValidated, "claims to validate"},
		"cmd/x/sinks.go::hostVarBuilds":    {rcDial, ""},
	}
	problems := strings.Join(readerProblems(table, found), "\n")
	for _, want := range []string{
		"cmd/x/new.go::washes reads a host value",            // unclassified
		"cmd/x/source.go::domainOf reads a host value",       // the nfsBootstrapDomain shape
		"cmd/x/source.go::entries reads a host value",        // groupvars Entries()
		"cmd/x/new.go::viaList is classified evaluated-sink", // claims the choke point and does not call it
		"cmd/x/gone.go::removed is in hostValueReaders",      // stale
		"cmd/x/sinks.go::failClosedRaw is classified fail-closed but reads a raw host value",
		"cmd/x/sinks.go::pathReturnsRaw is classified path but reads a raw host value and returns a string",
		"cmd/x/sinks.go::displayBuildsE is classified display but reads a raw host value and spells an `-e` argument",
		"cmd/x/sinks.go::hostVarBuilds is classified dial but reads a raw host value and spells an `-e` argument",
		"cmd/x/sinks.go::callsSink is classified dial but calls NewFreeIPAClientProvider",
		"cmd/x/sinks.go::doesNotValidate is classified validated but calls none of the DNS-name validators",
	} {
		if !strings.Contains(problems, want) {
			t.Errorf("the guard did not report %q:\n%s", want, problems)
		}
	}
	for _, fine := range []string{"brandNew", "::parses", "validatesFirst"} {
		if strings.Contains(problems, fine) {
			t.Errorf("the guard reported a correctly classified reader (%s):\n%s", fine, problems)
		}
	}
	// An evaluated-sink that does call the helper, with a note, is fine.
	good := map[string]*readerFacts{"cmd/x/ok.go::f": {hits: map[string]bool{"ansibleliteral.VarForEvaluation": true}, calls: map[string]bool{}}}
	if p := readerProblems(map[string]hostValueReader{"cmd/x/ok.go::f": {rcEvaluatedSink, "hands the address to -e"}}, good); len(p) != 0 {
		t.Errorf("a correct evaluated-sink was reported: %v", p)
	}
}
