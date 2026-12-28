package cmd

// deployPlaybook describes one entry in the `pilot deploy` menu: a
// plain-language "what do you want to do" choice mapped to its apply
// playbook, the name of the variable that gates its stage (almost
// always "stage"; os-patch-sla uses "patch_stage"), and anything else
// the wizard needs to ask before it can build a safe ansible-playbook
// command. This mirrors DELIVERY.md's "Playbook 對照表" — update both
// together when a playbook is added, renamed, or removed.
type deployPlaybook struct {
	Key             string        // stable id, unique across the catalog
	Label           string        // shown in the menu
	Playbook        string        // path relative to the ansible.cfg working directory
	DefaultGroup    string        // informational only — the playbook already defaults to this
	StageVar        string        // "stage" or "patch_stage"
	InfraRoles      []string      // non-empty => prompt a role select, sets -e infra_role=<choice>
	Note            string        // shown before running: prerequisites, resource sizing, draft status…
	VaultHint       string        // shown when offering the vault-file prompt; "" skips extra context
	PromptS3Config  bool          // true => ask about signed-mode S3 identity, sets -e seaweedfs_s3_config_path=<path>
	AutoHostVars    []autoHostVar // each => auto-detect a cross-role host address from inventory, sets -e <Var>=<ip>
	MonitoringFiles bool          // true => auto-pass workspace monitoring registry files
	Reconcile       bool          // true => eligible for pilot reconcile's day-2 declarative configuration flow
	Deploy          bool          // for a reconciler, also expose its install/update entry under deploy
}

// autoHostVar describes one "-e <Var>=<ip>" pilot deploy can offer to fill
// in automatically by resolving Group's first host from the same
// inventory (see resolveGroupHost), instead of making the user look the
// address up by hand and paste it into the free-form extra-vars prompt.
// This is the generic form of the "core service lives in exactly one
// group" convention several apply playbooks already assume — e.g.
// restic-backup's restic_s3_target_host wants the seaweedfs-s3 group's
// host, wazuh-fim's wazuh_manager_host wants the wazuh-manager group's.
type autoHostVar struct {
	Var   string // the -e variable name, e.g. "restic_s3_target_host"
	Group string // the inventory group whose first host's ansible_host to use
	Label string // human description shown in the prompt, e.g. "SeaweedFS S3 gateway(備份目的地)"
}

// deployCatalog is every playbooks/apply/*.yml entry the pilot CLI can
// drive in "single component" mode. Order matches DELIVERY.md's table.
// Entries with Reconcile:true support declarative reconciliation and are
// exposed through reconcile. They remain hidden from deploy unless Deploy
// explicitly enables both workflows (dashboard and thanos-query). Dedicated
// day-2 commands such as gateway-scope retain their existing boundary.
var deployCatalog = []deployPlaybook{
	{
		Key: "core-infra-provider", Label: "核心基礎服務 — NTP",
		Playbook: "playbooks/apply/core-infra-provider-apply.yml", StageVar: "stage",
		InfraRoles: []string{"ntp"},
		Note:       "DNS 已拆成獨立的 dns 項目(dns-apply.yml)。",
	},
	{
		Key: "dns", Label: "DNS 快取層(unbound,FreeIPA 前的第一層,自動分流)",
		Playbook: "playbooks/apply/dns-apply.yml", DefaultGroup: "dns", StageVar: "stage",
		Note: "設定在 group_vars/dns.yml(pilot edit 可改)。inventory 有 FreeIPA DNS 時,內部網域自動導向 FreeIPA,需先套用 freeipa-server;prod 至少 2 台。",
	},
	{
		Key: "docker", Label: "Container 引擎(Docker)",
		Playbook: "playbooks/apply/docker-apply.yml", DefaultGroup: "docker", StageVar: "stage",
		Note: "keycloak-db/keycloak、seaweedfs-s3、wazuh-manager、prometheus/thanos-query/alertmanager 等角色的前置，需先套用。",
	},
	{
		Key: "freeipa-server", Label: "FreeIPA 身份伺服器",
		Playbook: "playbooks/apply/freeipa-server-apply.yml", DefaultGroup: "freeipa-server", StageVar: "stage",
		VaultHint: "管理員 / Directory Manager 密碼(ipa_admin_password)",
	},
	{
		Key: "freeipa-client", Label: "把機器納入 FreeIPA(AAA)",
		Playbook: "playbooks/apply/freeipa-client-apply.yml", DefaultGroup: "freeipa-client", StageVar: "stage",
	},
	{
		Key: "freeipa-identity", Label: "管理 FreeIPA 使用者／權限(資料驅動,需要 vault roster)",
		Playbook: "playbooks/apply/freeipa-identity-apply.yml", DefaultGroup: "freeipa-server", StageVar: "stage",
		Note:      "資料驅動的 reconciler，需要一份 ansible-vault 加密的 roster 檔（範本：playbooks/apply/freeipa-identity.roster.example.yaml），接下來會問你 roster 檔路徑。",
		VaultHint: "roster 檔(含 ipa_users/ipa_groups/ipa_hbac_rules/ipa_sudo_rules 與 ipa_admin_password)",
		Reconcile: true,
	},
	{
		Key: "freeipa-dns", Label: "管理 FreeIPA DNS zones／records(資料驅動,day-2 reconciler)",
		Playbook: "playbooks/apply/freeipa-dns-apply.yml", DefaultGroup: "freeipa-server", StageVar: "stage",
		Note:      "資料驅動的 DNS reconciler；需在 freeipa-server host_vars 設定 freeipa_dns_manifest_file(絕對路徑，範本：playbooks/apply/freeipa-dns.manifest.example.yaml)。支援 zone 建立/刪除、A/AAAA/CNAME present record 的 value/TTL reconcile、明確 RRset 刪除與 authoritative prune;已對活體 FreeIPA server 實跑驗證(v1.0，見 docs/verification/freeipa-dns.md)。",
		VaultHint: "FreeIPA 管理員密碼(ipa_admin_password，跟 freeipa-identity 共用同一份 vault 檔)",
		Reconcile: true,
	},
	{
		Key: "freeipa-dns-client", Label: "把機器的 DNS resolver 指向 FreeIPA DNS(server/replica)",
		Playbook: "playbooks/apply/freeipa-dns-client-apply.yml", DefaultGroup: "freeipa-dns-client", StageVar: "stage",
		Note:      "依主機角色套用的 opt-in 角色(2026-11-17 起在 site.yml,inventory 指定給某台主機,全站部署就會改寫它的 resolver);與 freeipa-client(AAA 納管)互不相依,不需先做身分 enrollment。自動從 inventory 偵測 freeipa-server/freeipa-server-replica 裡沒把 freeipa_setup_dns 設成 false 的主機(FreeIPA 的 NS 紀錄還沒列出、未設 freeipa_setup_dns 的 replica 會被略過並警告),寫入前逐一確認每個 nameserver 都會回答;也可套用到 FreeIPA server/replica 自己身上(自動優先指向自己)。支援 Debian/Ubuntu(systemd-resolved)與 EL(NetworkManager)。",
		Reconcile: true,
	},
	{
		Key: "freeipa-ca-trust", Label: "把 FreeIPA integrated CA 裝進機器的 OS trust store",
		Playbook: "playbooks/apply/freeipa-ca-trust-apply.yml", DefaultGroup: "all", StageVar: "stage",
		Note:      "day-2/opt-in 角色(不在 site.yml);將 FreeIPA integrated CA 安裝到目標主機的 OS trust store，不要求該主機先完成 FreeIPA enrollment。",
		Reconcile: true,
	},
	{
		Key: "freeipa-nfs-server", Label: "FreeIPA Kerberos NFSv4 server",
		Playbook: "playbooks/apply/freeipa-nfs-server-apply.yml", DefaultGroup: "freeipa-nfs-server", StageVar: "stage",
		Note:      "目標主機必須先完成 freeipa-client enrollment；使用 canonical FreeIPA roster 建立 nfs/FQDN principal、keytab、ACL 與安全 exports（支援 RedHat 與 Debian/Ubuntu）。",
		VaultHint: "canonical roster 檔(含 FreeIPA admin 密碼與 nfs.servers)",
	},
	{
		Key: "freeipa-nfs-client", Label: "FreeIPA automount NFS client",
		Playbook: "playbooks/apply/freeipa-nfs-client-apply.yml", DefaultGroup: "freeipa-nfs-client", StageVar: "stage",
		Note: "主機必須先完成 freeipa-client enrollment；設定 IPA automount location，不修改 /etc/fstab。",
	},
	{
		Key: "freeipa-server-replica", Label: "第二台 FreeIPA server(multi-master HA replica)",
		Playbook: "playbooks/apply/freeipa-server-replica-apply.yml", DefaultGroup: "freeipa-server-replica", StageVar: "stage",
		Note:      "依主機角色套用的 opt-in 角色(2026-11-17 起在 site.yml,inventory 指定給某台主機,全站部署就會把它升級成 replica);primary 沒有原生 DNS 時,先做 playbook 檔頭的 MANUAL PRE-STEP,沒做會在任何變更前明確失敗。已於三台 vm-target 全鏈路實跑過,見 docs/verification/freeipa-server-replica.md §0/§5。",
		VaultHint: "既有 realm 的管理員密碼(ipa_admin_password)",
		Reconcile: true,
	},
	{
		Key: "freeipa-realm-replacement", Label: "把一台 FreeIPA client 換到另一個 realm(client-wave migration)",
		Playbook: "playbooks/apply/freeipa-realm-replacement-apply.yml", DefaultGroup: "freeipa-client", StageVar: "stage",
		Note:      "day-2/opt-in 角色(不在 site.yml);僅換 client 端 enrollment，不是 server 端 restore；舊 server 若已重裝/退役，本機 archive 只剩鑑識用途，不能拿來 rollback trust。見 docs/verification/freeipa-realm-replacement.md。",
		VaultHint: "新 realm 的管理員密碼(ipa_admin_password)",
		Reconcile: true,
	},
	{
		Key: "pilot-gateway-scope", Label: "發布 pilot-access-gateway scope 目標主機清單到 FreeIPA hostgroup",
		Playbook: "playbooks/apply/gateway-scope-apply.yml", DefaultGroup: "freeipa-server", StageVar: "stage",
		Note:      "day-2/opt-in 角色(不在 site.yml);只管理 pilot-target-<scope> 這一個 hostgroup 的成員關係，不建立/管理 gateway 主機本身。也可直接用 `pilot gateway-scope plan/reconcile` CLI(見 docs/superpowers/specs/2026-09-14-pilot-access-gateway-stateless-freeipa-portal-spec.md §9.6/§57)。見 docs/verification/pilot-gateway-scope.md。",
		VaultHint: "FreeIPA 管理員密碼(ipa_admin_password)",
		Reconcile: true,
	},
	{
		Key: "pilot-access-gateway", Label: "安裝 Pilot Access Gateway(stateless FreeIPA-backed SSH/sudo 存取閘道)",
		Playbook: "playbooks/apply/pilot-access-gateway-apply.yml", DefaultGroup: "pilot-access-gateway", StageVar: "stage",
		Note:      "2026-09-15 起 site.include:true(已在 site.yml,把這個角色加進 hosts.yml 本身就是核准動作,之後每次全站部署都會照常套用);目標主機必須先完成 freeipa-client enrollment 且已有正向 DNS record；`pilot-target-<scope>` hostgroup 需先由 pilot-gateway-scope 建立。⚠️ sshd ForceCommand 預設「開啟」(pilot_access_gateway_install_forcecommand=true，2026-09-14 起)——沒特別覆寫的話，登入這台主機的 portal 使用者會直接被導進 pilot portal、拿不到一般 shell；要暫時關閉請明確帶 -e pilot_access_gateway_install_forcecommand=false。加進 hosts.yml 前務必先在該主機(或同等 disposable vm-target)跑過 §55.1 鎖定回歸測試。⚠️ 2026-09-16 起 pilot_access_gateway_portal_automember 也預設「開啟」——每個 FreeIPA 帳號會自動成為 portal 使用者(預設排除 admin，保留 break-glass 路徑)，不再需要在 roster 逐一列名單；要改回「只有 roster 明確列出的人才能用」請明確帶 -e pilot_access_gateway_portal_automember=false。SSH session recording:設定 pilot_access_gateway_recording_session_store_url 時必須跟 pilot-session-store 共用同一個 vault 值 pilot_session_store_ingest_signing_key(site.yml 先部署 store 再部署 gateway);沒有 store 時，effective mode 為 terminal 的連線一律被拒絕。見 docs/verification/pilot-access-gateway.md。",
		VaultHint: "FreeIPA 管理員密碼(ipa_admin_password，僅安裝當下建立 reader service principal/keytab 用)",
	},
	{
		Key: "pilot-access-directory", Label: "安裝 Pilot Access Directory(跨 scope discovery/routing 入口)",
		Playbook: "playbooks/apply/pilot-access-directory-apply.yml", DefaultGroup: "pilot-access-directory", StageVar: "stage",
		Note:      "site.include:true(已在 site.yml，把這個角色加進 hosts.yml 本身就是核准動作，之後每次全站部署都會照常套用);目標主機必須先完成 freeipa-client enrollment 且已有正向 DNS record；只做跨 scope 的 discovery/routing 投影(docs/tmp/now/spec.md D1)，從不取代對應 pilot-access-gateway 的 fresh authorize。⚠️ sshd ForceCommand 預設「開啟」(pilot_access_directory_install_forcecommand=true)——沒特別覆寫的話，登入這台主機的 portal 使用者會直接被導進 pilot directory、拿不到一般 shell；要暫時關閉請明確帶 -e pilot_access_directory_install_forcecommand=false。加進 hosts.yml 前務必先在該主機(或同等 disposable vm-target)跑過鎖定回歸測試。見 docs/verification/pilot-access-directory.md。",
		VaultHint: "FreeIPA 管理員密碼(ipa_admin_password，僅安裝當下建立 reader service principal/keytab 用)",
	},
	{
		Key: "pilot-session-store", Label: "安裝 Pilot Session Store(terminal recording 加密持久化 + ingest/read API)",
		Playbook: "playbooks/apply/pilot-session-store-apply.yml", DefaultGroup: "pilot-session-store", StageVar: "stage",
		Note:      "site.include:true(已在 site.yml，把這個角色加進 hosts.yml 本身就是核准動作，之後每次全站部署都會照常套用);目標主機必須先完成 freeipa-client enrollment 且已有正向 DNS record；stateful(/var/lib/pilot-session-store)，這台主機從不是 SSH portal ingress(無 ForceCommand/HBAC)。需要 pilot_session_store_retention_days(無內建預設值)、pilot_session_store_key_id、pilot_session_store_master_key(vault，64 hex 字元)、pilot_session_store_ingest_signing_key(vault，64 hex 字元；pilot-access-gateway 用同一把 key 簽發 per-session ingest token)。pilot-access-gateway 那端以 pilot_access_gateway_recording_session_store_url/_ca_file 這組 group vars 指向這台 store(見 group_vars/pilot-session-store.example.yml)。見 docs/verification/pilot-session-store.md。",
		VaultHint: "FreeIPA 管理員密碼(ipa_admin_password，僅安裝當下建立 role-pilot-session-auditor group 用)+ master key/ingest token(openssl rand -hex 32)",
	},
	{
		Key: "pilot-access-target-policy", Label: "套用 Pilot Access target policy(captive SSH transport 的 target 端 sshd 限制)",
		Playbook: "playbooks/apply/pilot-access-target-policy-apply.yml", DefaultGroup: "pilot-access-target-policy", StageVar: "stage",
		Note:      "day-2/opt-in 角色(不在 site.yml);目標主機必須先是 freeipa-client，且不可同時是 pilot-access-gateway/pilot-access-directory。必填 pilot_access_target_gateway_addresses(gateway 連往 target 的來源 IP 清單，JSON list)。對 Gateway 位址來的每個 SSH session 拒絕 sshd forwarding(strict;remote-dev 另允許到 target loopback 的 local forwarding 給 VS Code Remote-SSH)，驗證通過後才加入 FreeIPA hostgroup pilot-transport-ready——gateway 只對這個 hostgroup 開 pilot-transport-v1。pilot_access_target_policy_state=absent 先移出 hostgroup 再移除 drop-in。見 docs/verification/pilot-access-target-policy.md。",
		VaultHint: "FreeIPA 管理員密碼(ipa_admin_password，只用於 pilot-transport-ready hostgroup 成員管理)",
	},
	{
		Key: "reverse-proxy", Label: "Nginx reverse proxy 基礎安裝",
		Playbook: "playbooks/apply/reverse-proxy-apply.yml", DefaultGroup: "reverse-proxy", StageVar: "stage",
		Note: "site.yml 角色(所有 reverse-proxy group 主機都會套用);只裝 nginx、關掉 distro default site、建立 Pilot config namespace，不管任何 endpoint 的 vhost——那是 internal-endpoint 的責任。Phase-1 骨架:目前只有 placeholder task,真正的 nginx 安裝邏輯待 spec.md §63 Phase 4 補上。",
	},
	{
		Key: "internal-endpoint", Label: "管理內部 FQDN 的 DNS/TLS/nginx route(資料驅動,day-2 reconciler)",
		Playbook: "playbooks/apply/internal-endpoint-apply.yml", DefaultGroup: "freeipa-server", StageVar: "stage",
		Note:      "資料驅動的 day-2 reconciler;需要在 freeipa-server host_vars 設定 internal_endpoint_manifest_file(絕對路徑)。管理內部 FQDN 的 DNS record、FreeIPA service certificate(certmonger)、以及可選的 nginx reverse proxy vhost。依賴 freeipa-server(sameHosts)、freeipa-dns(zone 必須先存在且為 merge mode)、freeipa-ca-trust(CA trust baseline)。Phase-1 骨架:目前只有 placeholder task,真正的 reconcile 邏輯待 spec.md §63 Phase 2/5/6/7 補上。",
		VaultHint: "FreeIPA 管理員密碼(ipa_admin_password，跟 freeipa-identity/freeipa-dns 共用同一份 vault 檔)",
		Reconcile: true,
	},
	{
		Key: "keycloak-db", Label: "Keycloak 的 PostgreSQL",
		Playbook: "playbooks/apply/keycloak-db-apply.yml", DefaultGroup: "keycloak-db", StageVar: "stage",
		VaultHint: "資料庫密碼(keycloak_db_password)",
	},
	{
		Key: "keycloak", Label: "Keycloak(IdP)",
		Playbook: "playbooks/apply/keycloak-apply.yml", DefaultGroup: "keycloak", StageVar: "stage",
		VaultHint: "管理員密碼與資料庫密碼(keycloak_admin_password / keycloak_db_password)",
	},
	{
		Key: "pam-oidc-sshd", Label: "SSH 走 OIDC 登入",
		Playbook: "playbooks/apply/pam-oidc-sshd-apply.yml", DefaultGroup: "linux-servers", StageVar: "stage",
	},
	{
		Key: "log-server", Label: "中央稽核日誌接收(SIEM)",
		Playbook: "playbooks/apply/log-server-apply.yml", DefaultGroup: "log-server", StageVar: "stage",
	},
	{
		Key: "audit-log-forwarding", Label: "主機稽核(auditd)+ 轉送到 log-server",
		Playbook: "playbooks/apply/audit-log-forwarding-apply.yml", DefaultGroup: "audit-log-forwarding", StageVar: "stage",
		AutoHostVars: []autoHostVar{{Var: "siem_forward_host", Group: "log-server", Label: "log-server(SIEM 轉送目的地)"}},
	},
	{
		Key: "wazuh-manager", Label: "Wazuh 中央伺服器(FIM/告警引擎 + CVE 掃描)",
		Playbook: "playbooks/apply/wazuh-manager-apply.yml", DefaultGroup: "wazuh-manager", StageVar: "stage",
		Note:         "Docker 部署，目標主機需先過 docker preflight，且至少 4 vCPU/8GB RAM/50GB 磁碟(見 docs/runbooks/wazuh-manager.md §5)。",
		AutoHostVars: []autoHostVar{{Var: "siem_forward_host", Group: "log-server", Label: "log-server(SIEM 轉送目的地)"}},
	},
	{
		Key: "wazuh-fim", Label: "Wazuh agent(檔案完整性監控 + auditd)",
		Playbook: "playbooks/apply/wazuh-fim-apply.yml", DefaultGroup: "wazuh-fim", StageVar: "stage",
		AutoHostVars: []autoHostVar{{Var: "wazuh_manager_host", Group: "wazuh-manager", Label: "Wazuh manager(enrollment 目的地)"}},
	},
	{
		Key: "seaweedfs-s3", Label: "S3 相容物件儲存(SeaweedFS)",
		Playbook: "playbooks/apply/seaweedfs-s3-apply.yml", DefaultGroup: "seaweedfs-s3", StageVar: "stage",
		PromptS3Config: true,
		VaultHint:      "簽章模式 S3 存取用的 identity(預設沿用 restic_aws_access_key_id / restic_aws_secret_access_key;per-repository 模式改由各 restic member 的 key 衍生,不能與 Prometheus／Thanos 共用這台 S3)",
	},
	{
		Key: "restic-backup", Label: "跨主機通用備份到 S3(restic)",
		Playbook: "playbooks/apply/restic-backup-apply.yml", DefaultGroup: "restic-backup", StageVar: "stage",
		Note:         "需要先有 S3 目的地(seaweedfs-s3 或外部 S3)，見 docs/runbooks/restic-backup.md §5。",
		VaultHint:    "S3 credentials 與 repository 加密密碼(restic_aws_access_key_id / restic_aws_secret_access_key / restic_password)",
		AutoHostVars: []autoHostVar{{Var: "restic_s3_target_host", Group: "seaweedfs-s3", Label: "SeaweedFS S3 gateway(備份目的地)"}},
	},
	{
		Key: "restic-maintenance", Label: "共用 restic repository 的集中保留與修剪(restic-maintainer)",
		Playbook: "playbooks/apply/restic-maintenance-apply.yml", DefaultGroup: "restic-maintainer", StageVar: "stage",
		Note: "只需一台，且必須同時屬於 restic-backup；client 不再自己 forget/prune，見 docs/verification/restic-maintenance.md。",
	},
	{
		Key: "log-shipping", Label: "把 log-server 的日誌轉送到 Loki",
		Playbook: "playbooks/apply/log-shipping-apply.yml", DefaultGroup: "log-server", StageVar: "stage",
		AutoHostVars: []autoHostVar{{Var: "loki_target_host", Group: "dashboard", Label: "Loki(dashboard 主機)"}},
	},
	{
		Key: "host-firewall", Label: "主機防火牆(inventory 與 contract 算出的基本規則 + YAML 操作者政策,day-2 reconciler)",
		Playbook: "playbooks/apply/host-firewall-apply.yml", DefaultGroup: "host-firewall", StageVar: "stage",
		Reconcile: true,
		Note:      "只由 `pilot reconcile --component host-firewall` 生效(預覽後才確認套用),不在 deploy 精靈也不在 site.yml:先 `pilot deploy` 讓服務與 Docker network 都存在,再 reconcile。必須設 host_firewall_policy_file(絕對路徑,至少放行目前的 SSH);基本規則一律從完整 inventory 算,--limit 只決定改哪些主機。inventory 改動後要重新 reconcile,否則既有主機不會放行新來源或新 port;見 docs/runbooks/host-firewall.md。",
	},
	{
		Key: "os-patch-sla", Label: "OS 補丁 SLA",
		Playbook: "playbooks/apply/os-patch-sla-apply.yml", StageVar: "patch_stage",
		Note: "旗標名稱是 patch_stage，不是 stage；沒有另外覆寫 target_group 時，預設目標 group 就等於你接下來選的 patch_stage(sandbox/staging/prod)；confirm/attestation 規則跟其它角色一致。",
	},
	{
		Key: "host-monitoring", Label: "被監控主機的監控 agent(node_exporter)",
		Playbook: "playbooks/apply/host-monitoring-apply.yml", DefaultGroup: "host-monitoring", StageVar: "stage",
		Note: "裝在任何被監控主機上,兩種 distro(Ubuntu/AlmaLinux)都走同一份 pinned 官方 release binary;prometheus 會自動從 inventory 的 host-monitoring group 展開 scrape target,不需要額外設定。",
	},
	{
		Key: "dcgm-exporter", Label: "GPU 主機的監控 agent(NVIDIA dcgm-exporter)",
		Playbook: "playbooks/apply/dcgm-exporter-apply.yml", DefaultGroup: "dcgm-exporter", StageVar: "stage",
		Note: "使用官方 Docker image + NVIDIA Container Toolkit；目標主機需要既有 Docker Engine，但不要求指派 docker role。沒有 GPU 或驅動未裝好的主機會被自動偵測並優雅跳過原生安裝,不會 fail。",
	},
	{
		Key: "prometheus", Label: "Prometheus + Thanos Sidecar",
		Playbook: "playbooks/apply/prometheus-apply.yml", DefaultGroup: "prometheus", StageVar: "stage",
		AutoHostVars: []autoHostVar{
			{Var: "thanos_s3_target_host", Group: "seaweedfs-s3", Label: "SeaweedFS S3 gateway(Thanos 物件儲存)"},
			{Var: "alertmanager_target_host", Group: "alertmanager", Label: "中央 Alertmanager"},
		},
		MonitoringFiles: true,
		Reconcile:       true,
	},
	{
		Key: "thanos-query", Label: "中央 Thanos Query",
		Playbook: "playbooks/apply/thanos-query-apply.yml", DefaultGroup: "thanos-query", StageVar: "stage",
		Reconcile:    true,
		Deploy:       true,
		AutoHostVars: []autoHostVar{{Var: "thanos_s3_target_host", Group: "seaweedfs-s3", Label: "SeaweedFS S3 gateway(Thanos 物件儲存)"}},
	},
	{
		Key: "alertmanager", Label: "中央 Alertmanager",
		Playbook: "playbooks/apply/alertmanager-apply.yml", DefaultGroup: "alertmanager", StageVar: "stage",
	},
	{
		Key: "snmp-exporter", Label: "每站 SNMP exporter(switch/router/UPS/PDU/BMC 監控)",
		Playbook: "playbooks/apply/snmp-exporter-apply.yml", DefaultGroup: "snmp-exporter", StageVar: "stage",
		Note: "目標主機需要既有 Docker Engine(sameHosts 依賴)。SNMP module/authProfile 設定(monitoring/snmp/catalog.yml)與對應密碼(vault 的 snmp_exporter_credentials)請先到 `pilot edit` → Monitoring → SNMP Catalog / SNMP 認證(vault) 建立,套用時會自動帶入 catalog 檔路徑。",
	},
	{
		Key: "detection-engine", Label: "中央 Detection Engine(adaptive anomaly detection)",
		Playbook: "playbooks/apply/detection-engine-apply.yml", DefaultGroup: "detection-engine", StageVar: "stage",
		AutoHostVars: []autoHostVar{
			{Var: "detection_metrics_source_host", Group: "thanos-query", Label: "中央 Thanos Query"},
			{Var: "detection_alertmanager_target_host", Group: "alertmanager", Label: "中央 Alertmanager"},
		},
	},
	{
		Key: "login-probe", Label: "每站外部 SSH/PAM 登入探測(FreeIPA canary 帳號，60 秒一次真實登入)",
		Playbook: "playbooks/apply/login-probe-apply.yml", DefaultGroup: "login-probe", StageVar: "stage",
		Note: "探測主機必須同時是 freeipa-client 與 host-monitoring(sameHosts 依賴)；預設探測 inventory 的 freeipa-client group 全部主機,canary 帳號與公鑰由 freeipa-identity roster 管理。",
	},
	{
		Key: "agent-controller", Label: "Agent Monitoring Phase 1(observe-only incident controller)",
		Playbook: "playbooks/apply/agent-controller-apply.yml", DefaultGroup: "agent-controller", StageVar: "stage",
		Note: "接收 Alertmanager webhook、正規化成 incident,派送唯讀診斷請求給外部 Agent Runtime;零 mutation 權限,不吃 SSH 憑證。experimental:選這個單一元件要帶 --show-experimental;inventory 把 agent-controller 角色指定給主機時,全站部署(site.yml)會直接套用它,不需要那個旗標。",
	},
	{
		Key: "dashboard", Label: "觀測畫面(Grafana + Loki)",
		Playbook: "playbooks/apply/dashboard-apply.yml", DefaultGroup: "dashboard", StageVar: "stage",
		Reconcile:    true,
		Deploy:       true,
		Note:         "自動先套用 inventory 中的 Thanos Query 與必要的同主機依賴，再設定 Grafana datasource；共置時使用 Docker DNS，不需要固定 IP。",
		AutoHostVars: []autoHostVar{{Var: "thanos_query_target_host", Group: "thanos-query", Label: "中央 Thanos Query"}},
	},
}
