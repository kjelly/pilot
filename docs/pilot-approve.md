# 核准者操作說明：`pilot-approve`

`pilot-approve` 在核准者自己的電腦上簽署部署核准與作廢，輸出一行簽好的字串。可以完全離線：不連網，
不讀工作區、inventory 或部署秘密，也不需要安裝 `pilot`。私鑰留在 SSH 金鑰代理，工具不讀私鑰檔。
字串的格式見 [`approval-signature-format.md`](./approval-signature-format.md)（kjelly/pilot#706）。

> **目前簽好的字串要自行送出。** 送出、列出待核准與查詢的命令尚未提供；pilot 在 apply 前檢查核准的功能也尚未實作。

## 1. 安裝

目前沒有發行檔，從原始碼建置（需要 `go.mod` 指定版本的 Go），把執行檔放進 `PATH`：

```bash
CGO_ENABLED=0 go build -o pilot-approve ./cmd/pilot-approve
./pilot-approve version
```

替其他平台建置時加上 `GOOS`（`linux`、`darwin`、`windows`）與 `GOARCH`（`amd64`、`arm64`）；Windows 的檔名用 `pilot-approve.exe`。

## 2. 確認代理中的金鑰

```bash
pilot-approve keys
```

每把金鑰一行：能不能用、指紋、類型、註解。可用的是 Ed25519、ECDSA P-256 與 3072 位元以上的 RSA；
`sk-` 類型（FIDO 安全金鑰）、憑證與其他曲線不支援。

- Linux、macOS 使用 `SSH_AUTH_SOCK` 指向的代理。
- Windows 使用系統的 OpenSSH Authentication Agent 服務（`ssh-agent`），不看 `SSH_AUTH_SOCK`。
- 代理中有多把金鑰時，每個簽署命令都要加 `--key '<指紋>'`（或整行公鑰）。工具不會自行挑選，也不接受檔案路徑。

## 3. 簽一次性核准

只核准一份計畫，由第一個採用它的執行用掉。計畫編號與 digest 從 preview 的輸出複製：

```bash
pilot-approve sign one-time --environment prod \
  --plan-id '<計畫編號>' --plan-digest '<計畫 digest>' --expires-in 2h
```

畫面會列出將要簽的內容。**逐項核對，特別是環境、計畫編號與 digest**，正確才輸入 `yes`；輸入其他任何內容都是取消。
記下 `approval id`，日後作廢要用完整的編號。

- 到期時間必填：`--expires-in`（`90m`、`4h`、`72h`）或 `--expires`，二擇一。
- 時間一定要寫時區，例如 `2027-01-04T18:00:00+08:00` 或 `2027-01-04T10:00:00Z`。沒有時區的時間會被拒絕。

## 4. 簽期間核准

在到期或次數用完之前可以重複使用。綁定範圍時，三個範圍欄位都要寫，省略是錯誤，不代表「全部」：

```bash
pilot-approve sign period --environment prod \
  --operations apply,preview --components host-monitoring,ntp --hosts '*' \
  --not-before 2027-01-04T13:00:00+08:00 --expires 2027-01-04T17:00:00+08:00 --max-uses 3
```

- **這會核准你尚未看過的計畫**：範圍內的每一份計畫，直到到期。
- `'*'` 代表全部，包含日後才新增的項目；要加引號，否則 shell 會先展開。有任何一個 `'*'` 時，確認要輸入環境名稱，不是 `yes`。
- `--not-before` 與 `--max-uses` 可省略。
- 只綁定一份計畫時，把三個範圍旗標換成 `--plan-id` 與 `--plan-digest`。

## 5. 簽作廢

```bash
pilot-approve sign revocation --environment prod --approval-id '<完整的核准編號>'
```

環境必須與那份核准相同；只給編號的前幾碼會被拒絕。

## 6. 檢視字串

```bash
pilot-approve inspect '<簽好的字串>'
pilot-approve inspect < approval.txt
```

顯示種類、各欄位、核准編號與簽署金鑰的指紋。`VALID SIGNATURE` 只表示「這把金鑰簽了這份內容」，
**沒有**檢查簽署者是不是核准者、是否用過或已作廢，以及部署主機的政策。無效時顯示 `NOT VALID` 與代碼，不顯示欄位。

核准另有一行 `time status`：尚未生效（`NOT VALID YET`，多久後生效）、有效期間內（`valid now`，多久後到期）或
已過期（`EXPIRED`，過期多久）。這只是提示，依**這台電腦的時鐘**判斷，部署主機以它自己的時鐘為準。
三種狀態的退出碼相同，簽章有效就是 0。作廢沒有有效期間，不顯示這一行。

把簽好的字串放在命令列參數，會留在 shell 歷史與行程清單，拿到字串的人可以搶先送出；不想留下時改由標準輸入提供（上面第二種寫法）。

## 7. 輸出與自動化

- 標準輸出只有簽好的那一行，其他訊息都在標準錯誤，可以直接接管線。
- `--output <檔案>` 改寫進新檔案（只有自己可讀），不覆寫既有檔案。Windows PowerShell 5.1 的 `>` 會改變檔案編碼，請改用 `--output`。
- 標準輸入不是終端機時無法確認，會拒絕簽署；`--yes` 略過確認，萬用範圍也一樣，只在內容已由別的方式核對過時使用。
- 簽好的字串不是秘密，但拿到的人可以替你送出，不要公開張貼。

| 退出碼 | 意義 |
|---|---|
| 0 | 完成 |
| 1 | 結果寫不出去，或非預期的失敗 |
| 2 | 輸入無效，或字串被拒絕 |
| 3 | 金鑰或代理的問題 |
| 4 | 使用者取消，沒有簽署 |

## 8. 常見的拒絕代碼

| 代碼 | 常見原因 | 處理 |
|---|---|---|
| `field_invalid` | 沒有到期時間、到期不晚於生效、時間沒有時區、範圍欄位省略或為空、名稱有大寫、核准編號不完整 | 依訊息指出的欄位修正 |
| `approval_expired` | 簽署時到期時間已經過了 | 檢查時區與電腦時間 |
| `key_type_unsupported` | `sk-` 金鑰、憑證、P-384、短於 3072 位元的 RSA | 換一把支援的金鑰 |
| `too_large` | 主機清單太長，字串超過 16,384 字元（約 370 台以上） | 分成數份核准 |
| `malformed` | 字串沒有複製完整，或中間被換行 | 重新複製；字串是一整行 |
| `signature_invalid` | 內容或簽章被改過 | 不要使用，請簽署者重簽 |
| `namespace_mismatch` | 把作廢當核准（或相反），或不是為此用途簽的 | 確認拿到的是哪一種字串 |
| `format_version_unsupported` | 由其他格式版本的工具簽出 | 用 `pilot-approve version` 比對版本 |

部署主機有自己的政策，可能拒絕這裡簽得出來的核准（例如期限太長）；工具不知道那些政策，無法事先判斷。
全部代碼見[格式文件](./approval-signature-format.md#refusal-codes)。

## 9. 支援狀態

「已驗證」只用於實際簽署並驗證過的組合。「只確認可建置」表示編譯得過，沒有在該平台執行過。

| 平台 | 軟體金鑰經 OpenSSH 代理 | PIV／PKCS#11 硬體金鑰 | TPM | Secure Enclave |
|---|---|---|---|---|
| Linux amd64 | 已驗證（2026-12-30，OpenSSH `ssh-agent`；Ed25519、ECDSA P-256、RSA 3072，並以 `ssh-keygen -Y verify` 交叉驗證） | 未驗證 | 未驗證 | 不適用 |
| Linux arm64 | 未驗證（只確認可建置） | 未驗證 | 未驗證 | 不適用 |
| macOS amd64、arm64 | 未驗證（只確認可建置） | 未驗證 | 不適用 | 未驗證 |
| Windows amd64、arm64 | 未驗證（只確認可建置） | 未驗證 | 未驗證 | 不適用 |

FIDO 安全金鑰的 `sk-` 類型在格式第 1 版不支援，不是「未驗證」。金鑰存放在 TPM 或硬體時，惡意程式在金鑰可用期間仍可能
要求簽署；請把金鑰設定成每次使用都要 PIN 或觸碰。
