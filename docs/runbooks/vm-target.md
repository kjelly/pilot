# Runbook — `pilot vm-target` (QEMU/KVM VM as a disposable target host)

> 撰寫日期：2026-06-30 (UTC)
> 對齊規範：見 `internal/vmtarget/vmtarget.go`、`internal/vmtarget/domainxml.go` 與 `cmd/pilot/cmd/vm_target.go`
> 維護者：sre

---

## 0. 一句話目標

> **`docker-target` 的高保真版**：用一台真 KVM 虛擬機當 disposable ansible target。
> 容器共享 host kernel 測不準的東西（kernel module、reboot/bootloader、LVM/檔系統、
> SELinux enforcing、真網卡），VM 都能測。代價是開機慢一點、host 要有 `/dev/kvm`。

跟 `docker-target` 共用同一套子命令形狀（up/down/list/run/verify/exec/snapshot/rollback），
差別只在 connection plugin：vm-target 產生的 inventory 是 `ansible_connection: ssh`，
所以**實際的 ansible 工作走的是既有、已驗證的 SSH 路徑**。

---

## 1. 什麼時候用 vm-target（vs docker-target）

| 你的 playbook 動到… | docker-target 夠用？ | 要 vm-target？ |
|---|---|---|
| package / config file / systemd service | ✅（記得 `--systemd`） | 不必 |
| 載入 kernel module、`sysctl` 一部分 | ✗ 共享 kernel | ✅ |
| 真正 `reboot` / bootloader / GRUB / initramfs | ✗ | ✅ |
| LVM / 磁碟分割 / filesystem / swap | ✗ | ✅ |
| SELinux enforcing、完整 nftables、多網卡 | ✗ | ✅ |

**只動 service/config 就別開 VM**——docker-target 更快更輕。

---

## 2. 前置需求

```bash
# host 要有這些（本機已驗證）：
virsh qemu-img cloud-localds ssh ssh-keygen qemu-system-x86_64
[ -e /dev/kvm ]                       # nested virt；CI runner 常常沒有
virsh net-list --all | grep default   # 一個 active 的 libvirt NAT 網路

# 一份 qcow2 cloud image 當 base（read-only backing），例如：
#   https://cloud-images.ubuntu.com/releases/noble/release/ubuntu-24.04-server-cloudimg-amd64.img
```

### 2.1 儲存目錄權限（重要）

per-target 的 `overlay.qcow2` / `seed.iso` 預設放在 `--vm-dir`
（default `/var/lib/libvirt/images/pilot`）。這個位置 **qemu(libvirt-qemu) 必須能存取**：
pilot 會在每個新 VM 的私有目錄上加最小 ACL（目錄 traverse、overlay 讀寫、seed ISO 唯讀），
因此不需要把 VM artifact 設成 world-readable 或 world-writable：

```bash
sudo mkdir -p /var/lib/libvirt/images/pilot
sudo chown "$USER":"$USER" /var/lib/libvirt/images/pilot
sudo chmod 0755 /var/lib/libvirt/images/pilot
# 父目錄 /var/lib/libvirt/images 是 0711 root → libvirt-qemu 可 traverse；
# pilot 對每個新 target 的私有 artifact 加 ACL，供 QEMU 存取。
```

> 不要把 `--vm-dir` 指到 `$HOME` 深處：libvirt 的 AppArmor profile 通常擋掉
> 家目錄路徑，VM 會起不來。

### 2.2 先起 `pilot services`，讓每台 VM 從第一次開機就走快取（建議預設做）

會重複起停同一批 VM（迭代開發、CI、重跑 spec）就該先起 host-side 快取，
不然每次 `apt install` / `docker pull` 都直接打公網，浪費頻寬也拖慢每一輪：

```bash
pilot services up --profile dev-lite   # 一次性、長駐；起 apt-cacher-ng + Pulp RPM + Harbor
pilot services status                  # 看 running/bind_ip/各服務健康狀態
```

服務資料放在 host（預設 `~/.local/share/pilot/cache/`），跟 VM 的 qcow2/state
分開；VM `down` 不會動到快取內容。起好之後，`vm-target up`/`topology` 帶
`--services local`（或 topology YAML 根層 `services: local`），新 VM 從
cloud-init 階段就把 APT/DNF repo 與 Docker Hub/Harbor proxy 指到這組本地快取：

```bash
pilot vm-target up --base-image "$BASE" --name infra-vm --ssh-user root \
  --services local
```

**fail-closed，不會偷偷退回公網**：沒先 `pilot services up`、服務不健康、或
選定的 libvirt network 探測不到 gateway，`--services local` 會直接讓 `up` 報錯
中止，而不是拿一台沒接快取的 VM 頂替。不需要快取（一次性、跑完即丟的 VM）就用
預設值 `--services none`。

```bash
pilot services down             # 停容器、保留快取資料（下次 up 重用）
pilot services purge --confirm  # 唯一會真的刪快取資料的動作
```

> **驗收狀態（2026-07-23）**：host 端 lifecycle（`up`/`status`/`down`/`purge`）
> 與 `vm-target`/`topology` 的 fail-closed 串接已實作並在 libvirt `default`
> network 上跑過健康檢查；VM 內實際透過快取安裝套件、拉 image 的完整
> disposable-VM 驗收（見 `docs/superpowers/specs/2026-07-23-host-local-services-design.md`
> 的 Task 8）仍待跑。跑完並補上真實 evidence 前，把 `--services local` 當
> 「省頻寬的建議預設」，別當成已驗收的路徑寫進 spec 的 Expected 行為。

---

## 3. 一次完整操作流程

```bash
export BASE=/var/lib/libvirt/images/pilot/noble-base.qcow2

# 3.1 起 VM（會 provision + 等開機 + 等 SSH 通才回）
# 會重複起停就先 `pilot services up`，再帶 --services local 吃本地快取（見 §2.2）；
# 一次性、跑完即丟就省略（等同 --services none）。
pilot vm-target up --base-image "$BASE" --name infra-vm --ssh-user root \
  --services local
# ▶ provisioning VM infra-vm (this can take a minute while it boots)…
# ✓ target infra-vm up
#   ip        : 192.168.123.90
#   ssh_user  : root
#   inventory : `pilot vm-target show-inventory --name infra-vm`

# 3.2 exec（走 SSH，no host shell）
pilot vm-target exec --name infra-vm -- uname -r
pilot vm-target exec --name infra-vm -- sh -c 'lsmod | head'

# 3.3 跑 playbook（自動帶 -i <ssh-inventory> -l infra-vm）
pilot vm-target run --name infra-vm -- playbooks/apply/<x>.yml -e ...

# 3.4 spec 驗證
pilot vm-target verify --name infra-vm -- docs/verification/<x>.md

# 3.5 snapshot / rollback（libvirt qcow2 snapshot；correct-by-construction）
pilot vm-target snapshot --name infra-vm --tag baseline
# ... 玩壞了 ...
pilot vm-target rollback --name infra-vm --tag baseline   # 連 disk state 一起還原

# 3.6 拆掉（destroy + undefine + 刪 overlay/seed + 清 state）
pilot vm-target down --name infra-vm
```

預設值：`--ssh-user root`、`--vcpus 2`、`--memory 2048`、`--network default`。

### 3.7 多機一鍵鏈：`topology test`（2026-07-18 實跑過）

多機情境(site.yml、跨 host 角色)用 `vm-target topology test` 一條命令跑完
「全 cluster snapshot → apply → 逐 spec verify → 冪等 → 失敗全 node
rollback」。若沒有既有 topology，加入 `--ephemeral` 會先建立宣告的所有 VM，成功或失敗後
自動拆除；故障時加入 `--keep-on-failure`，會保留未 rollback 的 VM，供 SSH 檢查 apply 後現場。
這個組合拒絕採用既有同名 VM，避免意外接管或刪除既有測試環境。首次實跑用的 smoke 拓樸(2 台 ubuntu-24.04,各 2GB/2vcpu):

```yaml
# topo-smoke.yaml
nodes:
  - name: topo-docker
    base_image: ubuntu-24.04
    memory: 2048
    vcpus: 2
    groups: [docker]
  - name: topo-log
    base_image: ubuntu-24.04
    memory: 2048
    vcpus: 2
    groups: [log-server]
```

```bash
pilot vm-target topology up   --topology topo-smoke.yaml
pilot vm-target topology test --topology topo-smoke.yaml \
    --playbook playbooks/site.yml \
    --verify docs/verification/docker.md=docker \
    --verify docs/verification/log-server.md=log-server \
    --verify-timeout 90
```

這次(2026-07-18)實跑的輸出摘要——site.yml 對 topology inventory 全站套用,
空 group 自動跳過,只有填了機器的 docker/log-server 真的套:

```
=== [Step 1/5] L1 Syntax Check ===
✓ Syntax check passed
=== [Step 2/5] Cluster snapshot: 2 node(s) (tag: pre-test-1784332883) ===
✓ Cluster snapshot created
=== [Step 3/5] L4 Apply Playbook (topology inventory) ===
✓ Playbook apply completed
=== [Step 4/5] L5 Verification Specs (2) ===
verdict: **PASS**  (pass=8 fail=0 skip=0)     # docker.md @ docker group
verdict: **PASS**  (pass=12 fail=0 skip=0)    # log-server.md @ log-server group
=== [Step 5/5] L6 Idempotency Check ===
PLAY RECAP *********************************************************************
topo-docker                : ok=13   changed=0    ...
topo-log                   : ok=18   changed=0    ...
✓ Idempotency check passed (changed=0)
🎉 ALL TESTS PASSED SUCCESSFULLY!
```

同一天的第一輪跑就真的抓到一個 site.yml 組合 bug 並實測了 auto-rollback:
log-shipping-apply.yml 在「純 rsyslog、沒裝 docker」的 log-server 上無條件跑
`docker_container_info`,整個全站 apply 炸掉 → topology test 自動把兩台 node
全部 rollback 回 pre-test snapshot(✓ Rollback successful)。修法:log-shipping
加「無 Loki 目標就 end_host 乾淨跳過」+「docker info fail-early gate」兩道
pre_tasks(見該 playbook 檔頭與 site.yml 註解)。

> 這次(2026-07-18)實跑早於 §2.2 的 `pilot services` 快取功能，`topo-smoke.yaml`
> 沒有 `services:` 欄位。之後重跑同一份 topology 想吃本地快取，先 `pilot
> services up`，再在檔案根層加一行 `services: local`（不必改 `nodes:` 任何欄位）。

### 3.8 VM 建在遠端 KVM host：`--remote`（2026-11-26 實跑過）

VM 建在另一台 KVM host 上；Ansible、`pilot verify`、evidence 仍在本機跑，經 SSH
ProxyJump 連進遠端 libvirt NAT 內的 guest，不開 DNAT、本機不需要到 NAT 子網的路由。
設計與完整驗收表見 `docs/superpowers/specs/2026-11-26-remote-vm-target-spec.md`。

**目前有效的事實快照**（2026-11-26：單機 candidate `55359bd`，topology candidate `c119018`）

| 項目 | 事實 |
|------|------|
| 目標環境 | 一台遠端 KVM host：Ubuntu 24.04.5、x86_64、glibc 2.39；登入帳號在 `libvirt` 群組；本機經 `~/.ssh/config` 的 alias（下文 `<kvm-alias>`）登入，alias 的 host key 已在本機 known_hosts |
| 遠端前置 | `cloud-image-utils`（必要）、`libguestfs-tools`（選用）、`/var/lib/libvirt/images/pilot` 屬於登入帳號、群組 `libvirt`、`0755`；sshd `AllowTcpForwarding yes` |
| inventory | `pilot vm-target show-inventory --remote <id> --name <n>` 產生；host 是邏輯名稱，`--hosts` 的 alias 是只含這台的 group |
| vault / 外部 state | 無 |
| spec ↔ inventory 對齊 | §8 驗收用 `core-infra-provider.md` 的 NTP 列，VM 以 `--hosts ntp` 建立並帶 `-e target_group=ntp`，對齊在 `-e target_group=` override |
| 證據 | `docs/evidence/vm-target/LATEST.md`。單機：`docs/evidence/vm-target/remote-vm-target.md`（`vm-target test --remote`：L4 `changed=3 failed=0`、L5 PASS 3/3、L6 `changed=0`，A1–A15）。topology：`docs/evidence/vm-target/remote-vm-target-topology.md`（`topology test --remote --ephemeral` 兩台：L5 PASS 6/6、L6 `changed=0`，B1–B5） |

本機設定（不進 Git，`ssh_host` 填自己的 alias）：

```yaml
# ~/.config/pilot/config.yaml
vm_target:
  default_remote: ""          # 空字串：不指定 --remote 時用本機
  remotes:
    lab:
      ssh_host: <kvm-alias>   # ~/.ssh/config 的 Host
      name_prefix: pilotacc   # 遠端 domain 名稱前綴；預設是本機使用者名稱
      request_timeout: 45m    # 第一次 up 要在遠端下載 cloud image
```

實際跑過的指令（輸出節錄；`--config`/`--data-dir` 省略）：

```bash
pilot vm-target up --remote lab --name t3 --hosts ntp --base-image ubuntu-24.04
# ✓ target t3 up
#   ip        : 192.168.122.6
#   inventory : `pilot vm-target show-inventory --remote lab --name t3`
pilot vm-target list --remote lab
pilot vm-target ssh  --remote lab --name t3 -- hostname     # pilotacc-t3
pilot vm-target show-inventory --remote lab --name t3 > inv.yml
ansible all -i inv.yml -m ping                               # "ping": "pong"
pilot vm-target exec --remote lab --name t3 -- sh -c 'echo out; echo err >&2; exit 7' </dev/null
# out / err，結束碼 0（與本機 exec 一致）
pilot vm-target snapshot --remote lab --name t3 --tag acc
pilot vm-target rollback --remote lab --name t3 --tag acc
pilot vm-target test --remote lab --name t3 \
    --playbook playbooks/apply/core-infra-provider-apply.yml \
    --spec docs/verification/core-infra-provider.md --verify-timeout 40 \
    --evidence-record docs/evidence/vm-target/remote-vm-target.md \
    -- -e infra_role=ntp -e target_group=ntp
# 🎉 ALL TESTS PASSED SUCCESSFULLY!
pilot vm-target down --remote lab --name t3

# topology（兩台互相 wire；檔案格式與 §3.7 相同，services 只能是 none）
pilot vm-target topology up --remote lab --topology topo-b.yaml --fresh
# ✓ wired r2 -> r1 (192.168.122.10)
# ✓ wired r1 -> r2 (192.168.122.9)
pilot vm-target topology inventory --remote lab --topology topo-b.yaml --out inv-b.yml
pilot vm-target topology down --remote lab --topology topo-b.yaml
pilot vm-target topology test --remote lab --ephemeral --topology topo-b3.yaml \
    --playbook playbooks/apply/core-infra-provider-apply.yml \
    --verify docs/verification/core-infra-provider.md=ntp --verify-timeout 40 \
    -- -e infra_role=ntp -e target_group=ntp
# 🎉 ALL TESTS PASSED SUCCESSFULLY!  （結束後兩台都拆掉）
```

產生的 inventory 走跳板機並 pin guest host key（`sshdial` 也接受同一份，Go engine 連得到）：

```yaml
      ansible_ssh_private_key_file: <data dir>/vm-target-remote/lab/t3/id_ed25519
      ansible_ssh_common_args: -o ProxyJump=<kvm-alias> -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<data dir>/vm-target-remote/lab/t3/known_hosts -o HostKeyAlias=pilot-lab-pilotacc-t3
```

行為（除了「libvirt 回答不了時」那一點，其餘在先前的 remote 實跑確認過，見 [`docs/evidence/vm-target/LATEST.md`](../evidence/vm-target/LATEST.md)；「libvirt 回答不了時」是 MG3 的修正，對應的實跑 G1–G4 在規格 §8，結果只記在 evidence record，這裡不宣稱已跑）：

- 遠端 worker 就是本機這支 `pilot`：每次指令先比對遠端
  `<遠端 $HOME>/.local/share/pilot-remote/bin/pilot-<sha256>`，沒有就上傳。本機與遠端的
  OS／架構必須相同。目前建出的 binary 動態連結 glibc，需要 `GLIBC_2.34`，遠端 glibc 不能更舊。
- 遠端 domain 名稱是 `<name_prefix>-<name>`；`list --remote` 只列自己前綴的 target。
- guest host key 在 `up` 時記下，每次 `get` 依 worker 的紀錄重寫本機 known_hosts；
  guest 換了 host key 時 ssh／Ansible 一律拒絕（`REMOTE HOST IDENTIFICATION HAS CHANGED`）。
- 同名但 UUID 不同的 domain：`exec`、`down` 等一律拒絕並保持原狀。
- libvirt 回答不了時（連不上、權限、逾時）：`down`、`exec`、`snapshot`、`rollback`、`reset`、`resize-disk` 一律拒絕、不改任何東西（state 記錄、VM 目錄、DHCP reservation、本機 session 都留著），`up` 的失敗清理在 domain 沒有被確認移除時也保留 state 記錄並說明；只有 libvirt **正面確認** domain 已經不存在（`virsh list --all --name` 成功而且沒有該名稱）時，`down` 才冪等地成功並清除一切。不依 `virsh` 的錯誤文字判斷。
- `down`、`rollback`、`reset` 會清本機 data dir 的 fact cache（`<data dir>/ansible/fact-cache`）。
- 連線在 `up` 中途斷掉：指令回報 `the result is unknown: run pilot vm-target list --remote lab`，
  但遠端 worker 不會因此停下（`ssh -T` 沒有 tty，sshd 不會送 SIGHUP），`up` 會在遠端自己做完；
  `list` 看得到它，`down` 會等它（同一個 domain lock）再拆掉。
- Ctrl-C（或 SIGTERM、SIGHUP）：pilot 先終止進行中請求的 ssh，印出復原指令，再以同一個信號結束
  （結束碼 130／143／129，與本機 Ctrl-C 相同）；不做任何清理（不 rollback、不拆 `--ephemeral` 的 target）。
  被中斷的 `up` 保留本機 session，並印出 `pilot vm-target down --remote <id> --name <name>`（同時移除
  遠端 target 與 session）；其他寫入類操作指引 `pilot vm-target list --remote <id>` 確認結果。
  遠端 worker 與 `exec` 的 guest 指令**不保證**停止（與上一點相同的原因），可能繼續跑到結束。
  啟動時就被忽略的信號（`nohup` 的 SIGHUP）維持被忽略。
- 一個 target 只能從建立它的 controller data dir 操作（金鑰在那裡）；換 data dir 會被拒絕。
- topology：所有 node 共用一個 remote backend，同時進行的請求不超過 `max_parallel`；`--fresh`、`--ephemeral` 只看自己前綴的 target；套用失敗時每台 rollback 後重新 wire。
- pilot 印出的 `pilot vm-target …` 提示（`up`／`list`／`topology` 結尾的下一步、`--keep-on-failure` 留下的 status／inventory／teardown 指令、node 沒在跑的錯誤）都會重複你選的主機：遠端（含 `default_remote`）加 `--remote <id>`，`default_remote` 存在而以 `--remote ""` 選本機時加 `--remote ""`，照這些提示執行不會落到另一台主機。已知缺口：遠端 worker 的訊息（例如重複 `up` 時的 ``run `pilot vm-target down --name <domain>` first``）原樣轉到 stderr，不帶 `--remote`；請自行加上 `--remote <id>`，照原樣對本機執行只會回 `no target named …`。
- 中斷只處理 SIGINT、SIGTERM、SIGHUP：SIGQUIT（Ctrl-\）與 stdout／stderr 的 SIGPIPE 會結束 pilot 但不結束隔離的 ssh（臨時檢查中觀察到，沒有測試涵蓋）；SIGKILL 無法處理。上傳 worker 時被中斷：遠端腳本在雜湊相符之後才發佈 binary，被截斷的上傳不會留在最終路徑。

踩過的坑：

- **`vm-target exec` 的 stdin**：stdin 不是 terminal 時會整個讀進來再送出；在 stdin 永遠不結束的環境
  （例如被其他程式以 pipe／socket 啟動）會一直等。這類呼叫一律加 `</dev/null`。
- **libvirt 把 base image 拿走**：domain 執行時 libvirt 把整條 backing chain 改成
  `libvirt-qemu:kvm 0600`，domain 拆掉後在這台 host 上沒有改回來。pilot 因此在無法讀取 base image 時以
  `qemu-img create -u`（給定大小）建 overlay、改用 raw image，digest 取自建立時存下的
  `<image>.sha256`。舊的、在這之前就被拿走的 image 沒有 digest，刪掉讓下次 `up` 重新下載即可。
- **`virt-customize` 在這台 host 失敗**：登入帳號不在 `kvm` 群組，`supermin` 也失敗，`up` 退回未客製的
  cloud image（python3 由 cloud-init 安裝，比較慢，但能用）。要 golden image 就把帳號加進 `kvm` 群組並裝
  `isc-dhcp-client`。

不支援（遇到會報錯，不會改走本機）：`run --sandbox`、`test --evidence-controller`、`--services`
非 `none`（topology 的 `services:`／`service_capabilities` 亦同）、`--vm-dir`。

---

## 4. correct-by-construction 設計（為什麼這條路寫得出正確的程式）

1. **不可變 base + per-target overlay**：base qcow2 唯讀，所有寫入落在
   `<dir>/overlay.qcow2`。每次 `up` 都是乾淨基底；rollback 還原 disk state
   是 libvirt 保證的精確還原（已用「建檔 → rollback → 檔案消失」E2E 驗證）。
2. **宣告式 provisioning**：cloud-init NoCloud seed 只注入 SSH 公鑰 + hostname，
   同輸入同結果。
3. **權威 IP，不用猜**：開機後問 libvirt（`virsh domifaddr --source lease`）拿
   dnsmasq 真實 lease，消掉「它拿到哪個 IP」的 race。
4. **固定 MAC**：由 name 雜湊出 `52:54:00:xx:xx:xx`，同 target 永遠同一個 lease。
5. **新風險面最小化**：新 code 只負責「生 VM + 等開機 + 給 (ip,user,key)」，
   接出來餵給既有 `ansible_connection: ssh` 路徑，ansible 那套完全沒動。

---

## 5. 踩過的坑（已寫進 code 註解 + 回歸測試，別再踩）

### 5.1 cloud-init seed 一定要走 **virtio disk**，不能用 cdrom ⚠️

`domainxml.go` 把 seed 掛成 **read-only virtio disk (`vdb`)**，不是 SATA/IDE cdrom。

> **症狀**：用 cdrom 時，q35 的 AHCI/sr 驅動在 early boot（cloud-init-local 跑
> `ds-identify` 時）還沒 ready → 找不到 datasource → **cloud-init 整個 boot 被
> 靜默停用** → 沒網路設定、沒 SSH key、沒 DHCP lease → `up` 卡 3 分鐘 timeout
> 且零線索。virtio-blk 一開機就在 → `ds-identify` 一定看得到 `cidata` label。
>
> 回歸測試：`TestRenderDomainXML_HasKeyBits`（assert `dev='vdb' bus='virtio'`
> 且不得出現 `device='cdrom'`）。

### 5.2 `undefine` 一定要帶 `--snapshots-metadata` ⚠️

`teardown` 用 `virsh undefine <uuid> --snapshots-metadata --managed-save --nvram`（2026-12-01 起以 UUID 而不是名稱；舊文件寫名稱）。

> **症狀**：只要 domain 被 snapshot 過，`virsh undefine`（不帶 flag）會拒絕，
> 而 teardown 又把錯誤吞掉 → `down` 之後留下一個**指向已刪 disk 的 dangling
> domain**。E2E 第一次就踩到（"DOMAIN STILL EXISTS"）。
>
> 回歸測試：`TestDown_UndefineClearsSnapshotMetadata`。

### 5.2.1 libvirt 回答不了時 `down` 會失敗（2026-12-01 起，本機與 `--remote` 相同）

`down`、`topology down`、`--ephemeral` 的清理，以及對有記錄 UUID 的 target 的 `exec`／`snapshot`／
`rollback`／`reset`／`resize-disk`，在 libvirt 回答不了（daemon 沒開、socket 權限、逾時）時**失敗並保留 state**；
以前它們靜默丟掉 state 與 VM 目錄，留下可能還活著的 domain。看到
`vmtarget: libvirt could not tell whether the domain exists` 時，先讓 `virsh -c qemu:///system list --all --name`
能回答，再重跑同一個指令。`down` 的 teardown 以 domain 的 UUID 動作，結束後再問一次 libvirt，仍在就失敗並保留一切。

libvirt 列得出該 domain（`virsh list --all --name` 有它），但 `virsh domuuid <name>` 讀不到 UUID 時，pilot 兩邊都不知道：
`down` 與 `up` 的失敗路徑都拒絕動作，所以不會自己移除它。操作者要用 virsh 以名稱手動移除：
`virsh -c qemu:///system destroy <name>`，再 `virsh -c qemu:///system undefine <name> --snapshots-metadata --managed-save --nvram`
（`destroy` 回「not running」可忽略）。移除後 libvirt 正面確認該 domain 已不存在，重跑 `vm-target down`
就會成功（確認過的不存在），並清掉 state 與 VM 目錄。

libvirt 回答不了時被信號中斷的 `up`（`--remote` 時 controller 端的中斷防護只結束 pilot、不做任何清理，見規格 §4.4）
會留下它的 state 記錄與 VM 目錄，由 `vm-target down` 移除。

libvirt 永久不存在（例如重灌主機、已不可能復原）時的復原：本 PR 沒有 `--force`；手動從 state 目錄（預設是 data dir）的
`vm-targets.json` 的 `targets` 刪除該筆記錄，並刪掉它的 VM 目錄（`<vm_dir>/<name>`）。
`--remote` 時 `vm-targets.json` 與 VM 目錄在遠端主機上，本機另外要刪
`<data dir>/vm-target-remote/<remote-id>/<name>/`。

### 5.3 `up` 失敗一定要清乾淨

`Up` 在拿到 IP / SSH 前的任何一步失敗，deferred teardown 會
destroy+undefine（以 domain UUID）、再向 libvirt 確認 domain 已不存在，才刪 dir 與 state（確認不了就保留 state，錯誤訊息說明用 `down` 移除）。注意 cleanup 綁的是 local build target，不是 named
return——`return nil, err` 不能把 teardown 的對象 null 掉（這個 nil-deref 也被
測試抓到了：`TestUp_CleansUpOnBootTimeout`）。

---

### 5.4 `--hosts` alias、SSH ControlPath、fact cache

2026-10-01 對 disposable VM 實跑過（`vb-facts`、`vb-ntp-cand`），摘要見
[`docs/evidence/vm-target/2026-10-01-198fb03.md`](../evidence/vm-target/2026-10-01-198fb03.md)。

- **alias 是 group，不是第二個 host**：`show-inventory` 只有一個 host（`--name`），
  每個 alias 在 `all.children` 下是只含這台 VM 的 group。`-l <alias>`、
  `-e target_group=<alias>`、`groups['<alias>']` 都選到這台；`hosts: all` 只跑
  一次。v1 spec 的目標 group 是 alias 時（例如 `core-infra-provider.md` 的
  `ntp`），VM 不必取同名：`vb-ntp-cand --hosts core,ntp` 的 `vm-target test`
  PASS。之前 alias 是同位址的 host，verify 會報
  `execution scope contains hosts outside spec targets: <VM 名稱>`。
- **每台 VM 自己的 ControlPath**：inventory 用 `ansible_ssh_args` 指到
  `/tmp/pilot-vmt-<uid>-<8 hex>/%C`（`$PILOT_SSH_CONTROL_BASE` 可換掉 `/tmp`），
  `show-inventory` 時建立目錄、`down` 時刪除；同名重建的 VM 拿到新目錄。放在
  `ansible_ssh_common_args` 沒有用：Ansible 先放 `ssh_args`，OpenSSH 取第一個
  值，所以以前實際用的一直是 `ansible.cfg` 的共用 `~/.ansible/cp/pilot-%C`。
  host 變數也蓋過 `ANSIBLE_SSH_ARGS`。
- **fact cache**：`ansible.cfg` 是 `gathering = smart` + 3600 秒 jsonfile cache，
  `pilot deploy`／`reconcile` 另外把 cache 放在 `<data-dir>/ansible/fact-cache`，
  是兩個不同的目錄。`up` 先刪掉這個名稱與每個 alias 在**兩個目錄**的舊 facts
  （任何一個刪不掉就不建 VM），`down` 再刪一次；`topology up/down` 走同一條路。
  `ansible.cfg` 那個目錄用 `ansible-config dump` 依當下目錄與環境變數解析；
  data-dir 那個只由 data dir 決定，不需要 `ansible-config`，目錄不存在就略過、
  不會建立。`up`/`down` 要用跟之後 `pilot deploy` 相同的 data dir
  （`--data-dir`、`PILOT_DATA_DIR`、config 的 `data_dir`，見 §6），否則清掉的是
  另一個 data dir 的 cache，要手動刪那個 data dir 下的
  `ansible/fact-cache/s1_<名稱>`。`rollback`/`reset` 不會刪：還原後的 VM 仍可能拿到
  還原前收集的 facts，需要時刪掉兩個目錄下的 `s1_<名稱>`。

## 6. State 檔在哪

- metadata（json）：pilot data dir 底下的 `vm-targets.json`（versioned + atomic save，同 docker-target）。
  Data dir 依序取 `--data-dir`、`PILOT_DATA_DIR`、config 檔的 `data_dir`、`~/.local/share/pilot`，
  所有命令一致，`vm-target run`/`verify` 的 `--data-dir` 也會傳給子行程 `pilot verify`（evidence 寫進同一個 data dir）。
- 磁碟/seed/key：`--vm-dir/<name>/`（`overlay.qcow2` / `seed.iso` / `id_ed25519`）
- libvirt network 的 DHCP 保留用 `/tmp/pilot-vmtarget-network-<network>.lock` 序列化：network
  是整台 host 共用的（`qemu:///system`），所以 lock 只看 network 名稱，不放在 data dir 或 `--vm-dir`；
  data dir、`--vm-dir` 不同的 pilot 用同一個 network 時仍互斥。lock 檔可以是別的使用者建立的
  （例如 `sudo` 跑過一次），pilot 只需讀取權限就能上鎖。
- **2026-09-25 之前**，vm-target 不讀 `PILOT_DATA_DIR` 與 `data_dir`，state 一律在
  `--data-dir` 或 `~/.local/share/pilot`。升級後若設了 `PILOT_DATA_DIR`/`data_dir`，而舊的
  `vm-targets.json` 還在 `~/.local/share/pilot`，每次執行會印一次
  `level=WARN msg="local state is in the data dir an older pilot used for it; …" file=vm-targets.json found_in=<舊目錄> data_dir=<現在的 data dir>`。
  pilot 不會搬移或刪除它；要繼續管理那些 VM，把 `vm-targets.json` 搬到 `data_dir`，或該次執行加 `--data-dir <found_in>`。

---

## 7. 已知限制 / 後續可做

| 限制 | 影響 | 解法 / 後續 |
|------|------|------|
| 需要 `/dev/kvm` | CI runner 常常沒有 nested virt | 挑有 KVM 的 runner；或 CI 走雲 VM |
| 開機 ~30–60s | 比 docker exec 慢很多 | 對需要 kernel 保真才用；batch 注意資源 |
| base image 要自備 + qcow2 | minimal image 的 cloud-init 行為有雷 | 建議用 **standard** server cloudimg（非 minimal） |
| 沒有 pre-bake/golden image 流程 | 每次靠 cloud-init 裝東西，重複起停很浪費頻寬 | `pilot services up` + `--services local`（見 §2.2）快取 apt/RPM/image，不必等 pre-bake image 流程也能省下大部分重跑成本；golden image 本身仍待後續加 `vm-target build`（packer / virt-customize），對齊 docker 的 `--image-pilot` |
| 單 host | 一個 target = 一台 VM | `--hosts` alias 已支援（每個 alias 是只含這台 VM 的 group，見 §5.4）；真多機拓樸走 `vm-target topology`（宣告式 spec，up/inventory/snapshot/rollback/reset/test 全套，實跑範例見 `docs/runbooks/freeipa-server-replica-ha-drill.md`） |
| `--services local` 的 disposable-VM 端驗收仍待跑 | 目前只驗過 host-side lifecycle + fail-closed 串接，VM 內實際吃快取裝套件/拉 image 尚無實測 evidence | 見 `docs/superpowers/specs/2026-07-23-host-local-services-design.md` Task 8；補完前別把 `--services local` 寫進任何 spec 的 Expected 驗收行為 |

---

## 8. 測試覆蓋

- `internal/vmtarget/vmtarget_test.go`：shim 化全部外部指令（`PILOT_VIRSH_BIN` /
  `PILOT_QEMU_IMG_BIN` / `PILOT_CLOUD_LOCALDS_BIN` / `PILOT_SSH_BIN` /
  `PILOT_SSH_KEYGEN_BIN`），不需要 hypervisor 就能跑 up/down/get/list/exec/
  snapshot/rollback/inventory + 上述三個回歸坑。
- `cmd/pilot/cmd/vm_target_test.go`：CLI 註冊 + flag 驗證。
- **真實 E2E（本機 KVM）已驗證**：up → exec(ssh) → `vm-target run` 跑 ansible
  （gather facts + **載入 `dummy` kernel module** + systemd module，`ok=6 failed=0`）
  → snapshot/mutate/rollback（mutation 消失）→ down（domain+dir 皆清乾淨）。

---

## 9. 變更紀錄

| 日期 | 版本 | 變更 |
|------|------|------|
| 2026-12-01 | v1.6 | §3.8、§5.2.1、§5.3：libvirt 回答不了時 `down`／`topology down`／`--ephemeral` 清理與有 UUID 的 target 的操作失敗並保留 state（本機行為有意改變），teardown 以 UUID 動作並再確認；手動復原步驟；§3.8 對「都已實跑」的說法收斂到實際跑過的範圍（規格 §5.6、§8 G1–G4） |
| 2026-11-26 | v1.5 | §3.8 補上 topology（`topology up/inventory/test --remote`），證據 `docs/evidence/vm-target/remote-vm-target-topology.md` |
| 2026-11-26 | v1.4 | 新增 §3.8：`--remote` 把 VM 建在遠端 KVM host（SSH worker + ProxyJump），實跑證據見 `docs/evidence/vm-target/LATEST.md`；同一輪實跑修了 libvirt 接管 base image 後 `up` 失敗的兩個問題 |
| 2026-10-01 | v1.3 | §5.4：`--hosts` alias 改成 group、每台 VM 自己的 SSH ControlPath、`up`/`down` 刪除 fact cache 舊紀錄（`docs/evidence/vm-target/2026-10-01-198fb03.md`） |
| 2026-06-30 | v1.0 | 初版：QEMU/KVM vm-target（up/down/list/show-inventory/run/verify/exec/snapshot/rollback），cloud-init NoCloud + qcow2 overlay + 權威 IP；修 virtio-seed / undefine-snapshots-metadata / up-cleanup 三個坑 |
| 2026-09-25 | v1.2 | §6：data dir 與其他命令一致（`--data-dir` → `PILOT_DATA_DIR` → `data_dir` → `~/.local/share/pilot`），`run`/`verify` 的 `--data-dir` 生效並傳給子行程；network lock 改成每個 libvirt network 一個、放在 `/tmp`（與 data dir、`--vm-dir` 無關）；舊位置 state 的遷移提示。證據見 `docs/evidence/data-dir/2026-10-01-077cf3c.md`（data dir 部分另見 `docs/evidence/data-dir/2026-09-25-92e6063.md`） |
| 2026-07-23 | v1.1 | 補§2.2：文件化 `pilot services up/status/down/purge` + `vm-target --services local` / topology 根層 `services: local` 的 host-local 快取用法（apt-cacher-ng + Pulp RPM + Harbor，fail-closed，不會退回公網）；VM 端完整驗收仍待補（見 §7） |
