package inventory

import "sort"

// roleContract is the single source of truth for one inventory role's
// generated companions: descriptive catalog text, shared group_vars
// stem (if any), vault skeleton sections (if any), and host_vars keys
// (if any) that have no safe cross-host default and must be scaffolded
// per host rather than shared.
type roleContract struct {
	Name          string
	Description   string
	GroupVarsStem string
	VaultSections []string
	HostVarsKeys  []string
}

// roleContracts must stay in the same order as inventory.example.yml's
// rendered leaf groups.
var roleContracts = []roleContract{
	{Name: "freeipa-server", Description: "FreeIPA 身份伺服器 (freeipa-server-apply.yml)", GroupVarsStem: "freeipa", VaultSections: []string{"freeipa"}},
	{Name: "freeipa-client", Description: "納入 FreeIPA 的機器 (freeipa-client-apply.yml)", GroupVarsStem: "freeipa", VaultSections: []string{"freeipa"}},
	{Name: "freeipa-server-replica", Description: "FreeIPA multi-master replica（opt-in，依主機角色套用，site.yml 在 freeipa-server 之後執行；已實跑驗證），見 docs/verification/freeipa-server-replica.md", GroupVarsStem: "freeipa", VaultSections: []string{"freeipa"}},
	{Name: "freeipa-nfs-server", Description: "Kerberos NFSv4 exports + ACL (freeipa-nfs-server-apply.yml)"},
	{Name: "freeipa-nfs-client", Description: "IPA automount client (freeipa-nfs-client-apply.yml)"},
	{Name: "freeipa-dns-client", Description: "DNS resolver 指向 FreeIPA DNS，與 freeipa-client 互不相依 (freeipa-dns-client-apply.yml)"},
	{Name: "reverse-proxy", Description: "Nginx reverse proxy 基礎安裝 (reverse-proxy-apply.yml)"},
	{Name: "dns", Description: "unbound 快取 DNS 層，內部網域自動導向 FreeIPA，需獨立主機 (dns-apply.yml)", GroupVarsStem: "dns"},
	{Name: "ntp", Description: "core-infra-provider-apply.yml -e infra_role=ntp", GroupVarsStem: "ntp"},
	{Name: "ntp-client", Description: "由 chrony 跟隨 ntp group 的 NTP server (ntp-client-apply.yml)；不可同時是 ntp 或 FreeIPA server/replica", GroupVarsStem: "ntp-client"},
	{Name: "docker", Description: "Container 引擎 (docker-apply.yml)"},
	{Name: "keycloak", Description: "IdP (keycloak-apply.yml)", VaultSections: []string{"keycloak-admin", "keycloak-db"}},
	{Name: "keycloak-db", Description: "Keycloak 的 PostgreSQL (keycloak-db-apply.yml)", VaultSections: []string{"keycloak-db"}},
	{Name: "linux-servers", Description: "SSH 走 OIDC 登入 (pam-oidc-sshd-apply.yml)", GroupVarsStem: "linux-servers"},
	{Name: "log-server", Description: "中央稽核日誌接收 (log-server-apply.yml)"},
	{Name: "audit-log-forwarding", Description: "主機稽核 + 轉送到 log-server (audit-log-forwarding-apply.yml)", GroupVarsStem: "audit-log-forwarding"},
	{Name: "wazuh-manager", Description: "Wazuh 中央伺服器，需先過 docker，資源需求見 docs/runbooks/wazuh-manager.md §5 (wazuh-manager-apply.yml)", GroupVarsStem: "wazuh-manager"},
	{Name: "wazuh-fim", Description: "Wazuh agent：FIM + auditd who-data (wazuh-fim-apply.yml)", GroupVarsStem: "wazuh-fim"},
	{Name: "seaweedfs-s3", Description: "S3 相容物件儲存，需先過 docker (seaweedfs-s3-apply.yml)"},
	{Name: "restic-backup", Description: "跨主機備份到 S3，見 docs/runbooks/restic-backup.md §5 (restic-backup-apply.yml)", GroupVarsStem: "restic-backup", VaultSections: []string{"restic-backup"}},
	{Name: "restic-maintainer", Description: "restic repository 的集中 forget/prune，每個 repository 一台且必須同時是該 repository 的 restic-backup member (restic-maintenance-apply.yml)，見 docs/verification/restic-maintenance.md", GroupVarsStem: "restic-maintainer"},
	{Name: "host-monitoring", Description: "被監控主機的監控 agent，node_exporter 強制 Basic Auth (host-monitoring-apply.yml)", GroupVarsStem: "host-monitoring", VaultSections: []string{"node-exporter-auth"}},
	{Name: "dcgm-exporter", Description: "GPU 主機的監控 agent，NVIDIA dcgm-exporter；需要既有 Docker Engine、但不要求 docker role，沒有 GPU 的主機自動優雅跳過 (dcgm-exporter-apply.yml)", GroupVarsStem: "dcgm-exporter", VaultSections: []string{"dcgm-exporter-auth"}},
	{Name: "alertmanager", Description: "中央 Alertmanager，只需一台 (alertmanager-apply.yml)", GroupVarsStem: "alertmanager", VaultSections: []string{"alertmanager"}},
	{Name: "snmp-exporter", Description: "每站 SNMP exporter，供該站 Prometheus scrape switch/router/UPS/PDU/BMC；Phase 0 skeleton，playbook 尚無任何 task (snmp-exporter-apply.yml)", GroupVarsStem: "snmp-exporter", VaultSections: []string{"snmp-exporter"}},
	{Name: "prometheus", Description: "每站 Prometheus + Thanos Sidecar，自動從 host-monitoring/dcgm-exporter group 展開 scrape target (prometheus-apply.yml)", GroupVarsStem: "prometheus", VaultSections: []string{"thanos-s3", "node-exporter-auth", "dcgm-exporter-auth"}, HostVarsKeys: []string{"prometheus_site_label"}},
	{Name: "thanos-query", Description: "中央 Thanos Query，只需一台 (thanos-query-apply.yml)", GroupVarsStem: "thanos-query", VaultSections: []string{"thanos-s3"}},
	{Name: "detection-engine", Description: "中央 Detection Plane：從 Thanos metrics 建立 adaptive SignalEvent (detection-engine-apply.yml)", GroupVarsStem: "detection-engine", VaultSections: []string{"detection-model-provider"}},
	{Name: "login-probe", Description: "每站外部 SSH/PAM 登入探測：以最小權限 FreeIPA canary 帳號每 60 秒真實登入每台 freeipa-client 主機，結果寫 node_exporter textfile (login-probe-apply.yml)", GroupVarsStem: "login-probe", VaultSections: []string{"login-probe"}},
	{Name: "agent-controller", Description: "Agent Monitoring Phase 1：observe-only incident controller，接收 Alertmanager webhook、派送唯讀診斷請求；experimental，只需一台 (agent-controller-apply.yml)", GroupVarsStem: "agent-controller", VaultSections: []string{"agent-controller"}},
	{Name: "host-firewall", Description: "依廠牌中立的 YAML 政策管理主機 inbound 防火牆；套用前檢查 SSH、未確認自動還原 (host-firewall-apply.yml)", GroupVarsStem: "host-firewall"},
	{Name: "dashboard", Description: "Grafana + Loki，只需一台 (dashboard-apply.yml)", GroupVarsStem: "dashboard", VaultSections: []string{"dashboard"}},
	{Name: "pilot-access-gateway", Description: "Stateless FreeIPA-backed SSH/sudo 存取閘道；day-2/opt-in，目標主機須先是 freeipa-client (pilot-access-gateway-apply.yml)", GroupVarsStem: "pilot-access-gateway", VaultSections: []string{"freeipa"}, HostVarsKeys: []string{"gateway_id", "gateway_scope"}},
	{Name: "pilot-access-directory", Description: "跨 scope discovery/routing 入口(single canonical SSH ingress)，只讀 FreeIPA 投影、從不取代 Gateway 的 fresh authorize；目標主機須先是 freeipa-client (pilot-access-directory-apply.yml)", GroupVarsStem: "pilot-access-directory", VaultSections: []string{"freeipa"}, HostVarsKeys: []string{"directory_id"}},
	{Name: "pilot-session-store", Description: "Terminal recording 的加密 durable persistence + TLS ingest API + Unix socket read/replay API；stateful，目標主機須先是 freeipa-client (pilot-session-store-apply.yml)", GroupVarsStem: "pilot-session-store", VaultSections: []string{"freeipa"}},
	{Name: "pilot-access-target-policy", Description: "Pilot Access Gateway captive SSH transport 的 target 端政策：對 Gateway 來的 session 拒絕 sshd forwarding，驗證後加入 FreeIPA pilot-transport-ready；day-2/opt-in，目標主機須先是 freeipa-client (pilot-access-target-policy-apply.yml)", GroupVarsStem: "pilot-access-target-policy", VaultSections: []string{"freeipa"}},
}

func roleContractsByName() map[string]roleContract {
	out := make(map[string]roleContract, len(roleContracts))
	for _, c := range roleContracts {
		out[c.Name] = c
	}
	return out
}

func roleNames() []string {
	out := make([]string, 0, len(roleContracts))
	for _, c := range roleContracts {
		out = append(out, c.Name)
	}
	return out
}

// RoleContracts returns the inventory role contract catalog in render order.
func RoleContracts() []struct {
	Name          string
	Description   string
	GroupVarsStem string
	VaultSections []string
} {
	out := make([]struct {
		Name          string
		Description   string
		GroupVarsStem string
		VaultSections []string
	}, len(roleContracts))
	for i, c := range roleContracts {
		sections := append([]string(nil), c.VaultSections...)
		out[i] = struct {
			Name          string
			Description   string
			GroupVarsStem string
			VaultSections []string
		}{
			Name:          c.Name,
			Description:   c.Description,
			GroupVarsStem: c.GroupVarsStem,
			VaultSections: sections,
		}
	}
	return out
}

// GroupVarsStemsForRoles returns the deduped, sorted set of group_vars stems
// implied by the given roles. Roles with no group_vars stem contribute nothing.
func GroupVarsStemsForRoles(roles []string) []string {
	contracts := roleContractsByName()
	seen := map[string]bool{}
	for _, role := range roles {
		stem := contracts[role].GroupVarsStem
		if stem != "" {
			seen[stem] = true
		}
	}
	out := make([]string, 0, len(seen))
	for stem := range seen {
		out = append(out, stem)
	}
	sort.Strings(out)
	return out
}
