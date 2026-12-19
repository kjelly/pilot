# Runbook — dcgm-exporter（GPU 主機的監控 agent：NVIDIA DCGM Exporter）

> 撰寫日期：2026-08-24 (UTC)
> 對齊規範：`docs/verification/dcgm-exporter.md`（v1.0）
> 維護者：sre

---

## 0. 目標與範圍

替有 GPU 的受管主機安裝 NVIDIA 官方的 `dcgm-exporter`（GPU 利用率/記憶體/
溫度/功耗等硬體層 metrics），跟 `host-monitoring`（node_exporter）同一類
Shape 但獨立成自己的 component——理由見 `docs/verification/host-monitoring.md`
開頭的說明：一個軟體一個 component，不要塞進 `host-monitoring` 那份
spec/playbook。

兩個設計決策，寫在這裡是因為它們不是顯而易見的預設選擇：

1. **官方 Docker image，不像 `host-monitoring` 走 pinned release binary**：
   `dcgm-exporter` 要連結 DCGM 共用函式庫（`libdcgm.so`）才能跟驅動溝通，
   NVIDIA 沒有提供可以像 `node_exporter` 那樣單一靜態 binary + 官方
   checksum 直接驗證的發佈形式，官方唯一穩定支援的發佈管道就是 Docker/OCI
   image。這是本 repo少數 docker-based 而非 binary-based 的 per-host agent，
   依賴 `docker` component（見 contract `dependencies`）。
2. **強制 HTTP Basic Auth，沒有選填 escape hatch**：跟 `host-monitoring`
   v1.1 的 node_exporter 一樣，GPU 使用細節用純文字攤在網路上是主機偵查
   資訊洩漏。實測確認 `dcgm-exporter` 3.x 也支援跟 `node_exporter` 相同的
   `exporter-toolkit` `--web-config-file` 機制（`docker run --entrypoint
   dcgm-exporter nvidia/dcgm-exporter:<tag> --help` 可看到這個 flag），套用
   方式完全比照 `host-monitoring`。

不安裝 NVIDIA GPU 驅動本身——驅動是主機佈建階段的前提，`nvidia-smi -L`
探測失敗就代表這個前提不成立，整段原生安裝優雅跳過（見 spec §0/§5）。

## 1. §0.5 事實快照（AGENTS.md §2）

這個元件**沒有用 `pilot vm-target`**（disposable KVM VM）測試——這批 VM
沒有 GPU passthrough，無法真的跑 `dcgm-exporter`。改用使用者提供的一台真實
GPU 主機，走 AGENTS.md §0.1「真實主機」測試路徑（`ansible-inventory -i <inv>
--graph` 讀事實，`ansible-playbook -i <inv>` 直接跑，跟 vm-target 是同一套
紀律）：

```
$ ssh <host> hostnamectl
 Static hostname: test
 Operating System: Ubuntu 24.04.4 LTS
 Kernel: Linux 6.8.0-138-generic
 Architecture: x86-64
 Virtualization: kvm
 Hardware Vendor: QEMU

$ ssh <host> nvidia-smi -L
GPU 0: NVIDIA RTX PRO 6000 Blackwell Server Edition (UUID: GPU-e009dde2-bf13-e6f8-b84b-ce972e854349)
```

測試前該主機**沒有安裝 Docker**、也沒有 NVIDIA Container Toolkit repo；GPU
驅動（`nvidia-driver-580-server-open` 系列）已由主機佈建階段裝好（不屬於本
playbook 套用範圍）。

Tested revision：本檔對應的 spec/playbook 首次落地時的工作樹（新增
`docs/verification/dcgm-exporter.md`、`playbooks/apply/
dcgm-exporter-apply.yml`、`contracts/dcgm-exporter.yaml`）。

## 2. 部署（apply）

依賴鏈：先套用 `docker`（見 contract `dependencies: [{component: docker,
relation: sameHosts}]`），再套用 `dcgm-exporter`。

```bash
ansible-playbook -i <inv.yaml> playbooks/apply/docker-apply.yml
ansible-playbook -i <inv.yaml> playbooks/apply/dcgm-exporter-apply.yml \
    -e dcgm_exporter_basic_auth_password=<password>
```

真實輸出（docker）：

```
PLAY RECAP *********************************************************************
gpu-1                       : ok=5    changed=2    unreachable=0    failed=0    skipped=2    rescued=0    ignored=0
```

真實輸出（dcgm-exporter，首次 apply，ドライラン修好兩個 check-mode bug
之後——見 §7）：

```
PLAY RECAP *********************************************************************
gpu-1                       : ok=25   changed=7    unreachable=0    failed=0    skipped=4    rescued=0    ignored=0
```

手動雙重確認認證行為（不只是相信 spec 的 grep）：

```bash
$ curl -sS -o /dev/null -w 'unauth=%{http_code}\n' http://127.0.0.1:9400/metrics
unauth=401
$ curl -sS -u prometheus:<password> -o /dev/null -w 'auth=%{http_code}\n' http://127.0.0.1:9400/metrics
auth=200
$ curl -sS -u prometheus:<password> http://127.0.0.1:9400/metrics | grep DCGM_FI_DEV_GPU_UTIL
DCGM_FI_DEV_GPU_UTIL{gpu="0",UUID="GPU-e009dde2-...",modelName="NVIDIA RTX PRO 6000 Blackwell Server Edition",...} 0
```

真實 GPU 型號、UUID 都出現在回傳的 metrics 裡——確認這不只是容器啟動成功，
是真的透過 NVIDIA Container Toolkit 的 `nvidia` runtime 把 GPU 裝置傳進了
容器，DCGM 也真的連上驅動讀到資料。

## 3. 驗證（spec C1–C9）

```bash
go run ./cmd/pilot verify docs/verification/dcgm-exporter.md -i <inv.yaml> -l dcgm-exporter
```

```
verdict: **PASS**  (pass=9 fail=0 skip=0)
```

## 4. 冪等重跑（idempotency）

```bash
ansible-playbook -i <inv.yaml> playbooks/apply/dcgm-exporter-apply.yml \
    -e dcgm_exporter_basic_auth_password=<同一個password>
```

```
PLAY RECAP *********************************************************************
gpu-1                       : ok=21   changed=0    unreachable=0    failed=0    skipped=8    rescued=0    ignored=0
```

`changed=0`——確認 bcrypt hash 的 fingerprint 機制真的擋住了「密碼沒變也
重新雜湊、重寫檔案、重啟容器」這個陷阱，跟 `host-monitoring` 的 node_exporter
同一種設計。

## 4a. 「port 已被其他程式佔用」自動偵測（NVIDIA GPU Operator 情境模擬）

在跑 apply 前，先用一個假的容器佔住 9400 port，模擬「這台 GPU 主機已經有
Kubernetes NVIDIA GPU Operator 部署自己的 dcgm-exporter DaemonSet」：

```bash
$ docker rm -f pilot-dcgm-exporter
$ docker run -d --name fake-foreign-exporter -p 9400:8080 nginx:alpine
$ ss -ltn '( sport = :9400 )'
LISTEN 0 4096 0.0.0.0:9400 0.0.0.0:*
```

重跑 apply（**不需要**先移除假容器）：

```
TASK [Report: skipping native install (port already served by something else)] ***
    "msg": "9400/tcp 已經被監聽,且不是本 playbook 管理的 pilot-dcgm-exporter 容器
    ——跳過原生安裝以避免搶 port。這台主機很可能已經透過 Kubernetes NVIDIA GPU
    Operator 的 DaemonSet 部署了自己的 dcgm-exporter(見 spec §5)。"
}
PLAY RECAP *********************************************************************
gpu-1                       : ok=8    changed=0    unreachable=0    failed=0    skipped=21   rescued=0    ignored=0
```

`changed=0`，OS/架構/密碼 gate 全部正確跳過，沒有搶 port——確認偵測邏輯
有效。移除假容器、重跑 apply 恢復正常安裝，`pilot verify` 再度
`PASS (pass=9 fail=0 skip=0)`，確認偵測邏輯只在真的被別人佔用時才跳過，
不會誤判自己剛裝好的容器。

## 4b. 診斷（pilot_diagnose_component）

`pilot_diagnose_component`（MCP，`--enable-diagnose`，observe 模式即可呼叫，
不需要寫入權限）對 `dcgm-exporter` 回報四個彼此獨立的部分，資料全部來自
`contracts/dcgm-exporter.yaml` 的 `diagnostics` 區塊與目標主機**自己**的
inventory 值，呼叫端不能指定指令、容器名稱或 port：

```
pilot_diagnose_component {host: <inventory 主機名>, component: dcgm-exporter}
```

目標主機端全程唯讀（只執行 `docker inspect`/`docker logs`、`cat
/sys/module/nvidia/version`、`timeout … nvidia-smi -L`、`ss -Htln`）；
pilot 在 controller 端照既有行為重寫 inventory，這不是目標主機上的寫入。

### 輸出欄位

每個部分都有 `status`（封閉集合，見下）、`reason`（為什麼是這個狀態）與
`step_ids`（結論是從哪幾個 `steps[]` 推出來的）：

| 區段 | 內容 |
|------|------|
| `container` | 容器存在與否、`state`（Docker 的 `State.Status` 原值）、`running`/`restarting`/`paused`/`oom_killed`、**最後一次結束碼** `exit_code`（Docker 回報「從未結束」時 `exit_recorded=false`，此時**沒有** `exit_code`——`State.ExitCode` 的 0 不是任何程式的結束碼，不會被當成「結束碼 0」）、`started_at`/`finished_at`、`restart_count`、`restart_policy{name,maximum_retry_count}`、`docker_error`（`State.Error`，已遮蔽並限長）、`health`（只有狀態字，不含 health check 的輸出） |
| `accelerator` | `driver`（kernel module 是否載入、版本）與 `nvidia_smi`（`nvidia-smi -L` 的結果、GPU 數）兩個子項分開回報，外層 `status` 由兩者推導 |
| `listen` | 檢查的 `port`、`port_source`、`port_basis` 或 `port_note`（見下）、`host_socket`（主機 `ss` 看到的 LISTEN socket 與位址）與 `docker_mapping`（Docker 說它發布的 port 對應）**分開**回報 |
| `logs` | 有界、已遮蔽的容器日誌尾端：`window`、`line_limit`、`byte_limit`、`line_byte_limit`、`lines`、`redacted`、`truncated`、`truncated_by` |

`status` 只會是：`ok`、`absent`、`exited`、`restarting`、`not_running`、
`not_listening`、`not_loaded`、`tool_missing`、`failed`、`timeout`、`no_gpu`、
`driver_unavailable`、`permission_denied`、`unknown`、`not_applicable`。

- `absent` 只在 Docker 明確回答 `No such container`（rc 1、stdout `[]`、stderr
  含該字樣）時才出現。**Docker 29 在 daemon 連不上、socket 沒權限時一樣回 rc 1
  與 stdout `[]`**（`internal/diagnose/testdata/dcgm` 的真實擷取），所以這兩種
  情況是 `unknown`/`permission_denied`，不會被讀成「容器不存在」。
- 任何一個 step 沒有拿到指令結果（連不上主機、模組失敗、逾時），**只有**
  它自己負責的那個部分變成 `unknown`/`timeout`，其他部分照實回報；只有
  所有 step 都連不上主機時 `verdict` 才是 `unreachable`。
- 容器不存在時，`accelerator` 與 `listen` 仍然會檢查（容器沒了不代表驅動與
  port 沒有狀況），`logs` 為 `not_applicable`。

### nvidia-smi 的失敗模式

`nvidia-smi -L` 一律包在 `timeout -k 2 <N>`（N 由 step 逾時推出，2–10 秒）裡，
驅動卡死時由 `timeout` 回 124/137，結果是 `timeout` 而不是整個 step 沒有回應：

| 狀態 | 條件 |
|------|------|
| `tool_missing` | `timeout` 回 127，**且** stderr 有它自己的「找不到指令」訊息（行首是 `timeout:`、含 `No such file or directory`；GNU coreutils、uutils、busybox 的實際訊息見 `internal/diagnose/testdata/dcgm/timeout-command-not-found.*`） |
| `unknown`（`timeout` 找不到） | Ansible 無法啟動 `timeout` 本身（launcher 的 ENOENT）：`nvidia-smi` 根本沒有被執行，**不是** `tool_missing`，`reason` 指名 `timeout` |
| `timeout` | `timeout` 回 124/137（驅動卡住） |
| `no_gpu` | rc 6 或輸出 `No devices were found` |
| `driver_unavailable` | rc 9，或輸出 `couldn't communicate with the NVIDIA driver`、`Driver/library version mismatch`、`Failed to initialize NVML` |
| `permission_denied` | rc 4 |
| `failed` | 其他非 0（含 `timeout` 的 125/126）；**沒有** `timeout` 自己的訊息的 127（例如 `nvidia-smi` 缺少它載入的函式庫，動態載入器以 127 結束）也是 `failed`，`reason` 說明無法分辨是 `nvidia-smi` 不存在還是它自己回 127，不下「工具不存在」的結論 |
| `not_loaded`（`accelerator` 外層） | `/sys/module/nvidia/version` 不存在（kernel module 沒載入）；比 `nvidia-smi` 找不到更優先，因為模組沒載入就解釋了後者 |

rc 6/9 與上面的訊息來自 NVIDIA 文件，**不是**目標主機的擷取（這批 VM 沒有
GPU，見 `internal/diagnose/testdata/dcgm/README.md`）。

### Port 與 NAT（`listen`）

- port 取自目標主機 inventory 解析後的 `dcgm_exporter_port`（`port_source:
  inventory`），主機沒有值時用 contract 的預設 9400（`contract_default`）。
  值若是未渲染的 Jinja 樣板、含有 ansible-core 2.22 對 vault 值印出的遮蔽
  placeholder（整個或一部分）、非整數或超出 1–65535，`port_source` 是
  `unresolved`、整個 `listen` 是 `unknown`，且**不會**執行任何 socket 探測——
  port 只會以驗證過的整數進入指令。被遮蔽的值不是真正的 port，`port_note` 只說
  原因，不重印該值（部分遮蔽的值含有秘密的真實片段）。pilot 讀 inventory 用的是
  Ansible 以 `--output` 寫出的 listing，ansible-core 2.22.0/2.22.1 不遮蔽它，所以
  正常情況下讀到的是真值；這是對遮蔽那個 channel 的 Ansible 的第二道防線
  （kjelly/pilot#455）。
- `port_basis` 與 `port_note` 互斥：port 解析成功時 `port_basis` 說明來源與看不到
  的東西（見下），**沒有** `port_note`；解析不出來時才有 `port_note`（原因，與
  `listen.reason` 相同）。兩者名稱不同是刻意的：audit 紀錄把任何非空的 `*_note`
  欄位視為「診斷回報缺少 evidence」，所以 `port_note` 只在 port 真的無法解析（本來
  就缺 evidence）時出現，一個健康、完整觀察的診斷不會因為說明 port 來源而被標成
  `evidence_completeness: incomplete`。
- **看不到的**：部署時用 `-e dcgm_exporter_port=…` 或放在 vault 的值不會出現在
  解析後的 inventory，所以 `port_basis` 會提醒：那種部署以後，診斷檢查的是
  inventory 的值而不是實際發布的 port，請以 `docker_mapping` 對照。
- `host_socket` 是主機 `ss -Htln "sport = :<port>"` 看到的 LISTEN socket；
  `docker_mapping` 是 Docker 回報的發布規則（容器在跑時用 `NetworkSettings.Ports`，
  否則用設定的 `HostConfig.PortBindings`，`source` 欄位會標明）。兩者是不同的事
  實：停用 userland proxy 時 Docker 以 NAT 發布 port，**沒有**主機 socket，
  所以「Docker 有發布、主機沒有 socket」只是並列顯示，不單獨把 `verdict` 判成
  `degraded`；兩者都沒有才是 `degraded`。Docker 對應無法判斷（daemon 連不上、
  沒權限）而主機也沒有 socket 時是 `insufficient_evidence`。

### 日誌的界限與遮蔽

- 時間：contract 的 `logs.lookback`（`dcgm-exporter` 是 `30m`，沒寫時預設 30 分鐘，
  上限 24 小時）。執行中的容器讀最近這段時間；已停止的容器讀**最後一次結束之前**
  的這段時間（不然停了一小時的容器會讀到一段空的、看起來很健康的日誌）。
- 行數：`docker logs --tail 50`。回來剛好 50 行代表視窗內可能還有更舊的，標
  `truncated`（`truncated_by: line_limit`）。
- 位元組：保留的日誌最多 16 KiB（超過時丟最舊的行，`byte_limit`）、單行最多 1024
  位元組（`line_length`）。位元組上限是 pilot 收到輸出後才套用，`docker logs`
  本身只有行數上限，沒有主機端的位元組上限。`logs.lines`、`steps[]` 裡日誌步驟
  的 evidence 與 audit 紀錄都由同一個選擇（最新的 50 行、其中放得進 16 KiB 的最新
  幾行）產生，所以 evidence 不會比診斷回報的更多；位元組上限丟掉較舊的行時，
  evidence 的第一行是 `[pilot omitted N older log lines …]`。一份回應裡的日誌文字
  有明確上限：`logs.lines`、舊的平面欄位 `recent_error_lines`（為既有讀取者保留，
  內容與 `logs.lines` 相同）與 evidence 各一份，各至多 16 KiB（evidence 多一行說明），
  合計至多約 48 KiB。
- 遮蔽：每一行先用 repo 既有的 `ansible.RedactSecrets` 遮蔽再截斷，`redacted`
  標示有行被遮蔽；`State.Error` 同樣處理。`RedactSecrets` 有已知的限制，本功能
  沒有擴充它：不處理 `Authorization` 標頭裡 Bearer 這個字之後的 token（只遮蔽標頭名稱
  後面的那個字，token 本身留著）、URL 內的 `user:password@`、AWS access key id、
  文字敘述中的密碼與跨多行的私鑰。日誌裡可能出現這些形狀的程式不應依賴這個
  遮蔽。
- `docker inspect` 的完整輸出含 `Config.Env`，所以 `steps[]` 與持久化的 audit
  紀錄只放投影（`container` 區段），不放原始 JSON。
- **控制端的 Ansible log 不記錄診斷步驟的結果。** 每個診斷步驟都是一次真實的
  `ansible` ad-hoc 執行，JSON callback 會印出該步驟的**完整**結果：完整的
  `docker inspect` JSON（含 `Config.Env` 與 labels）和**未截斷**的 `docker logs`
  stdout/stderr。controller 的 `ANSIBLE_LOG_PATH`（`<data-dir>/ansible/ansible.log`）
  只經 `ansible.MaintainLog` 的遮蔽，那是逐行 assignment 樣式：名稱像 `PASSWORD`、
  `TOKEN` 的環境變數會被遮蔽，名稱看不出是秘密的值（例如 snmp-exporter 的 env_file
  注入的 `SNMP_<REF>_COMMUNITY`、`SNMP_<REF>_USERNAME`）與 labels 不會。所以
  `realDiagnoseAdHocRunner` 對它啟動的每個 ad-hoc 指令都把 `ANSIBLE_LOG_PATH` 設成
  `/dev/null`（`keepValuesOutOfAnsibleLog`，在 `ansible.HoldCommandLog` 之前）：步驟的
  結果只經 MCP 輸出與 audit 紀錄，兩者都是投影或已遮蔽的內容（`EvidenceView`、
  上面的遮蔽與位元組上限）。MCP 的 diagnose 工具、`pilot_diagnose_monitoring_pipeline`
  的 runtime 階段、`pilot_diagnose_drift` 與 `pilot repair` 的 dependency preflight
  都走這個 runner，共用的 `RuntimeStateStep` 取回的 docker runtime 元件（contracts
  目前宣告 docker runtime 的有 alertmanager、dcgm-exporter、prometheus、
  snmp-exporter）因此同樣不進 log。代價：diagnose 的 ad-hoc 步驟不再出現在
  `ansible.log`，要看某一步實際跑了什麼，看該次呼叫的 audit 紀錄。這只涵蓋
  diagnose 的 runner；`pilot verify` 等其他會執行 spec 指令的路徑不在內，spec row
  不應讀出含 secret 的 `docker inspect`。測試：
  `TestDiagnoseStepsKeepContainerEnvironmentOutOfTheAnsibleLog`（對照組是沒有關掉
  log 的 runner，會把 community、username、label 與日誌行寫進 log）、
  `TestDiagnoseComponentSNMPKeepsContainerEnvironmentOutOfOutputAuditAndAnsibleLog`、
  `TestRepairDependencyPreflightKeepsContainerEnvironmentOutOfTheAnsibleLog`。
- docker 的 logging driver 若不支援 `docker logs`（例如 `syslog`），日誌區段是
  `unknown` 並附 docker 的訊息，不影響其他區段。

### 需要的權限

連線使用者必須能使用 Docker daemon socket（在 `docker` group，或 inventory
設定 `ansible_become`）。沒有權限時 `container` 是 `permission_denied`，其他部分
照常。`ss`、`cat /sys/module/nvidia/version`、`nvidia-smi` 不需要 root。

### verdict

沿用 `pilot_diagnose_component` 既有規則：任何一個部分無法判斷（`unknown`、
`timeout`、`tool_missing`、`failed`、`permission_denied`）→ `insufficient_evidence`；
否則有確定的負面證據（容器 `absent`/`exited`/`restarting`/`not_running`、
`nvidia` 模組 `not_loaded`、`no_gpu`、`driver_unavailable`、port 沒有 socket 也
沒有 Docker 發布）→ `degraded`；其餘 `healthy`。

### 驗證範圍與限制

- 容器、日誌、port 的解析與分類由 `internal/diagnose` 以真實擷取的 fixture
  （`internal/diagnose/testdata/dcgm`）測試；Ansible 對這些指令的行為由
  `cmd/pilot/cmd/mcp_diagnose_component_real_test.go` 以真實 ansible-core 與真實
  `timeout`/`ss` 驗證（`docker`/`nvidia-smi` 是印出擷取內容的替身）。
- **GPU 健康路徑沒有在任何 target 上跑過**：vm-target 沒有 GPU，所以
  `nvidia-smi -L` 成功、模組已載入的組合只由上面的 fixture 與替身驗證。
- `logs.lookback` **只有 docker 來源讀它**（`docker logs --since`）。systemd 來源
  固定讀 `journalctl -u <unit> --no-pager -n 30`，contract 裡寫了 `lookback` 也沒有
  作用（`detection-engine`、`login-probe` 目前就是這樣寫的）；`pilot contract lint`
  不擋這個組合，因為擋它要先改既有的兩份 contract。

## 5. 已知留白

- 這份 spec 只驗證 exporter 本身；把 `dcgm-exporter` group 接進
  `prometheus.md` 的 scrape 設定（比照 `host-monitoring.md` 的
  `node_exporter_targets` 自動展開）尚未實作。
- 只驗證過 x86_64 + Ubuntu 24.04；`arm64`（Jetson）與其他 distro 家族未測試
  （見 spec §5）。
- 非 MIG GPU 主機維持不帶 `SYS_ADMIN`、Docker 預設 seccomp 的最小權限設定。
  但偵測到 active MIG instance 時，playbook 會自動加入 `SYS_ADMIN` 與
  `seccomp=unconfined`；否則 DCGM 3.6.1 的 CacheManager 會以 `Error: -17`
  退出，9400 不會監聽。這是已在 RTX PRO 6000 Blackwell MIG host 實測的相容性
  例外，不是為了啟用 profiling metrics。

## 6. Teardown

這是使用者提供的真實主機，不是拋棄式 vm-target，測試結束後**保留**
`pilot-dcgm-exporter` 容器 + NVIDIA Container Toolkit 在跑（等同一次真實
部署），未執行 teardown。如需移除：

```bash
docker rm -f pilot-dcgm-exporter
rm -rf /etc/dcgm-exporter
apt-get remove -y nvidia-container-toolkit
rm -f /etc/apt/sources.list.d/nvidia-container-toolkit.list
```

## 7. 踩過的雷（真實 GPU 主機實測時發現）

寫 spec/playbook 時憑經驗設計的部分，在真的 GPU 主機上跑時踩到三個真 bug：

| 症狀 | 根因 | 修法 |
|------|------|------|
| `--check --diff` 對一台**乾淨、沒有 GPU** 的主機模擬跑，也會回報「GPU 偵測到、port 被其他程式佔用」而整段跳過原生安裝——跟真實狀態完全相反 | `command`/`shell` 模組沒有 check-mode 模擬能力，ansible-core 在 `--check` 下會直接跳過這些 task，但**合成一個假的 `rc=0`/`stdout=""` 結果**（不是留 undefined）。`nvidia-smi -L`、`ss -ltn` 的 port 檢查、`docker ps` 的自身容器檢查三個探測 task 都沒有強制真的執行，導致 `rc==0` 的判斷永遠成立，`--check` dry-run 完全不可信 | 三個讀取型探測 task 都加 `check_mode: false`，強制在 `--check` 下也真的執行（同一份 SSH session 上真的跑 `nvidia-smi -L`/`ss`/`docker ps`），確保 dry-run 反映真實主機狀態；跟 `audit-log-forwarding-apply.yml` 既有的讀取型 probe 慣例一致 |
| 加上前一項修法後，`--check` 對一台**有 GPU 但從零開始**的主機跑，會在「Render web-config.yml」直接 crash：`Error while resolving value for 'content': object of type 'list' has no attribute 1` | `htpasswd` 這個 CLI 是**這支 playbook 自己**在同一次 apply 用 `apt` 裝的；`--check` 下這個安裝步驟只被模擬，binary 根本不存在，`htpasswd -nbBC 10 ...` 這個 task 本身在 check mode 下被跳過、合成 `stdout=""`，後面 `.split(':', 1)[1]` 對空字串 split 出的單一元素 list 取索引 1 就爆炸——跟 `host-monitoring-apply.yml` runbook §7 記載的第二個坑是同一個成因，只是這裡表現成 crash 而不是靜默錯誤 | 產生 bcrypt hash（Step 6）與依賴它的 render web-config.yml / 寫 fingerprint（Step 7）三個 task 都加 `and not ansible_check_mode`，延後到真正 apply，**不**對這些 task 用 `check_mode: false`（那招只適合前提條件來自「前一次已完成的 apply」的情境，這裡的前提條件恰好是同一次 check-mode run 才會建立的東西） |
| `pilot verify` 對 C1/C4/C5 三個 row 全部回報 `module_error`：C1 是 `rc=2: Error executing command`，C4/C5 是 `Syntax error in template: unexpected '.'` | C1 用了 `command -v nvidia-ctk`——`command` 是 shell builtin，`ansible.builtin.command` 模組不啟動 shell，直接找不到叫 `command` 的執行檔。C4/C5 用了 Docker 自己的 Go template 語法 `docker inspect -f '{{.Config.Image}}'`/`'{{.HostConfig.Runtime}}'`——ansible ad-hoc 的 `-m command`/`-m shell` 會對整個 Command 字串跑 Jinja finalization，任何 `{{ ... }}` 都被當成 Jinja 表達式解析，開頭是 `.` 的寫法對 Jinja 是語法錯誤，直接 `module_error`。跟 `docs/verification/dashboard.md` C14 那段記載的是同一個 Jinja finalization 陷阱（那邊也點名 `docker.md` C6 本身也踩在這個坑上，屬既存缺陷）。另外實測發現 `docker inspect` 的 `.Config.Image` 欄位在這個環境裡被 Docker 解析成 `sha256:...` digest，不是原本下的 tag 字串，即使繞開 Jinja 問題這個欄位本身也驗不到想驗的東西 | C1 改用 `nvidia-ctk --version`（純執行檔呼叫）；C4 改用 `docker ps --filter name=... --no-trunc`（純文字表格輸出，人類可讀的 tag 字串仍在）+ `grep -oE`；C5 改用 `docker inspect ... \| grep -oE '"Runtime": *"[^"]+"'`（印出完整 JSON 再 grep，不觸發 `-f`/`--format`）。全程不出現任何 `{{`/`}}` 字元 |

三者都在真實 GPU 主機的 `--check --diff` 與 `pilot verify` 階段抓到，修完後
真正 apply（§2）、冪等重跑（§4）、port-occupied 情境（§4a）都乾淨通過，
沒有殘留問題。

## 8. 變更紀錄

| 日期 | 版本 | 變更 | 變更者 |
|------|------|------|--------|
| 2026-08-24 | v1.0 | 初版：`dcgm-exporter` 元件落地，真實 GPU 主機（Ubuntu 24.04 + NVIDIA RTX PRO 6000 Blackwell）實跑 apply/verify/idempotency/port-occupied 情境全 PASS；修好 2 個 check-mode 真 bug + 1 個 spec 層 Jinja finalization/digest-vs-tag 真 bug | sre |
| 2026-12-19 | v1.1 | 新增 §4b：`pilot_diagnose_component` 對 `dcgm-exporter` 回報容器（存在、狀態、最後結束碼或「沒有結束紀錄」、重啟次數與政策）、有界已遮蔽日誌、NVIDIA 驅動與 `nvidia-smi`、主機 TCP LISTEN 與 Docker port 對應（kjelly/pilot#632）；`contracts/dcgm-exporter.yaml` 新增 `diagnostics`。同一個變更修正共用的 docker runtime-state 指令（原本含 `{{ }}`，被 Ansible 當成樣板，從未到達 Docker）；行為變更：`pilot_diagnose_drift` 對 docker 元件原本回 `missing_live_evidence`（runtime 狀態取不到），修正後會真的查容器，可能回 `IN_SYNC` 或 `DRIFTED`；diagnose 的 ad-hoc 步驟不再寫 controller 的 `ansible.log`（見 §4b） | pilot |
