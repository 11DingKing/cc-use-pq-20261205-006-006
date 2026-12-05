# 联院密文交接站

实验室把已经形成的结果交给有权复核的协作单位。交接站保存密文和交接证据，记录何时接受提交、授权下载以及最终由谁确认。报告正文由发送方在本地封装、由收件方在本地开封。项目用不透明二进制文件表示报告。

## 运行

运行环境使用 Node.js 22.23.4 和 npm 10.9.9，无第三方包。测试与验收使用 OpenSSL 生成短期合成证书。服务与请求工具在回环地址运行，双方都校验证书，传输使用 TLS 1.3。服务端证书需包含 IP 地址 `127.0.0.1` 的主体备用名。CA、证书和私钥从参数指定的本地文件读取。将服务器数据库、收件日记和私钥保存在各自受限的目录中。

```sh
npm start -- serve --database relay.sqlite --port 8443 --cert server.pem --key server.key --ca ca.pem
npm test
npm run build
npm run acceptance
npm run demo
```

验收启动实际服务和收件程序，在独立临时目录验证不可信证书失败、密文重复提交、接收站重启后的交接、未领取完的对象停止可用以及既有收讫记录的复核。

## 登记与发件

先用 `fingerprint --cert <文件>` 计算证书 SHA-256 指纹。通过 `admin enrol --database <库> --input <JSON>` 登记 `operator`、`institution`、`role` 和 `fingerprint`。角色为 `sender` 或 `recipient`。同一经办人可登记多个证书。登记不改变证书本身的链验证，撤销指定登记后既有 TLS 连接也不能再使用该证书办理请求。撤销命令是 `admin disable`，输入含 `fingerprint`。

使用 `admin create` 建立跨机构通道。输入含 `route`、`sender`、`recipient`、`purpose`、`sealingKey`、`maxLifetimeMs`、`enabled`。用途为 `review` 或 `verification`。收件人将标准 base64 编码的 X25519 SPKI DER 公钥交给管理员，私钥由收件方保管。使用 `admin revise` 传入通道编号、`expectedRevision` 及更新后的用途、公钥、最长有效期和可用性。通道两端的身份始终由创建记录确定。修订要求当前版本匹配，生效后旧版本中尚无正式收讫的包不能再领取。

发送方经 HTTPS 获取通道描述并保存为本地 JSON。用 `seal --route <描述文件> --input <报告> --out <密文文件> --expires <UTC毫秒>` 生成待发件。可传入 32 位小写十六进制 `--request`，默认生成随机值。每次业务提交持有同一密文文件用于重试。原文上限 256 KiB，包头绑定通道、通道版本、提交号、用途、收件公钥指纹及有效截止时间。密文封装使用临时 X25519 密钥、HKDF-SHA-256 与 AES-256-GCM。服务端在未知正文的条件下核对包结构、摘要、当前通道和提交身份。

## HTTPS 请求

`call` 可发起协议请求，指定 `--address`、`--cert`、`--key`、`--ca`、`--path`，写入时另加 `--method POST --input <JSON>`。可通过 `--out` 保存成功响应。读取和写入都按证书查经办人权限，所有响应禁止缓存。写操作使用 UTF-8 `application/json`，请求体上限 360 KiB。API 的操作编号为正整数，错误响应带 `error` 和 `message`。

| 方法与路径 | 说明 |
| --- | --- |
| `GET /v1/routes` | 查询当前经办人可见通道，支持 `after` 和 `limit`。 |
| `GET /v1/routes/:route` | 取得当前通道用途、收件公钥、最长有效期与版本。 |
| `GET /v1/routes/:route/backlog` | 按版本查询等待、领取中、历史授权下载和终态数量。 |
| `POST /v1/deliveries` | 上传整个密文包。同身份同原件重试返回原交接编号，改包复用提交号失败。 |
| `GET /v1/deliveries` | 按编号倒序分页，`after` 为上一页的 `next`，`limit` 至多 100。 |
| `GET /v1/deliveries/:id` | 读取当前交接状态及密文摘要。 |
| `GET /v1/deliveries/:id/history` | 按事件编号正序查询，继续查询时把 `next` 传给 `after`。 |
| `POST /v1/deliveries/:id/claim` | 指定 32 位小写十六进制 `claim`，开启至多 30 秒的领取票。 |
| `GET /v1/deliveries/:id/content?lease=...` | 使用前一步领取票下载密文和摘要。 |
| `POST /v1/deliveries/:id/receipt` | 提交 `lease`、`envelopeDigest` 和 `outcome`。已核对取得为 `accepted`，无法开封可明确记为 `unreadable`。 |
| `POST /v1/deliveries/:id/withdraw` | 发件方撤回尚未终结的交接，提交 `reason`，取值 `superseded-copy`、`wrong-context` 或 `sender-request`。 |

领取票绑定证书和交接编号。过期或撤销后，另一个合格证书可以重新领取，此前的授权记录保留。下载日志证明服务批准释放，并不证明远端已保存文件。收讫和撤回是互斥的提交状态。已经发出的文件可能位于收件设备，撤回操作限制后续服务端领取。已签收结果支持原证书、原票据、原摘要和同一结果重试。

## 收件、恢复与对账

可用 `collect --address <服务地址> --cert <证书> --key <TLS私钥> --ca <CA> --opening-key <解封私钥> --journal <本地日记库> --delivery <交接编号> --out <目标文件>` 一次完成领取、核验、保存与收讫。目标文件以仅当前系统用户可读写的权限创建。收件日记不会存入正文或密钥。出现请求中断，用同一证书、地址、库和输出位置再次执行。若文件已核验且已持久保存，工具按原领取票补办收讫。旧票失效而交接仍可用时，重新领取并确认原内容。如果本地已有无关文件，收件停止并保护已有文件。

也可以手工下载后使用 `open --input <下载响应文件> --key <解封私钥> --out <目标文件>`。核验及保存成功后再提交收讫。管理员可执行 `admin history` 查登记和交接操作，使用 `admin reconcile --database <库> --delivery <交接编号>` 核对存储摘要、历史通道、领取票、事件与终态是否一致。对账只读取当前库里的持久证据，发现不一致时报告异常且以非零状态退出。

## 交接院：暂存区与阅览区分离

本地验密完成只代表报告已在收件设备上落地，不代表已经可以交给阅览端。`yard` 工作区把两类文件分目录管理，避免暂存件与可阅览件混在同一可用目录：

- `<yard>/staging/` 是**本地待交接区域**。把 `collect` 的 `--out` 指到这里的 `delivery-<编号>.report`，文件只表示“已经网络领取、已经本地验证并暂存”。
- `<yard>/reading/` 是**阅览工具可拿到的报告区域**。只有 `handover` 通过一次当前资格核查后，报告才以 `delivery-<编号>.report` 发布到这里，并写入同名 `delivery-<编号>.basis.json` 依据侧车，冻结通道与版本、信封/正文摘要、领取票据、服务端事件和交接当时的核查结论。目录权限 0700，报告与依据文件 0600。

收件日记（`--journal` 的 SQLite）在既有 `collections` 表之外追加 `yard_handovers`、`yard_checks`、`yard_dispositions` 证据表。日记只追加和更新处置事实，**不会被删除**；撤回或资格变更后仍能查到处置范围。

### 接续操作 `handover`

```sh
# 领取、验密、保存与收讫仍由 collect 完成，输出放在暂存区
npm start -- collect --address https://127.0.0.1:8443 --cert board.pem --key board.key --ca ca.pem \
  --opening-key board-opening.key --journal yard/diary.sqlite \
  --delivery 12 --out yard/staging/delivery-00000012.report

# 接续：实时核查该编号当前领取资格，通过后才把报告发布进阅览区
node bin/relay.js handover --address https://127.0.0.1:8443 \
  --cert board.pem --key board.key --ca ca.pem \
  --journal yard/diary.sqlite --yard yard --delivery 12
```

每次交接都重新请求 `GET /v1/deliveries/:id`（并附带历史与通道描述），旧领取票和日记里的完整文件都不能单独产生以后一直可用的资格。决定与退出码：

| `decision` | 触发条件 | 本地处置 | 退出码 |
| --- | --- | --- | --- |
| `handed` | 实时状态为 `available`；或为 `acknowledged` 且能核对到匹配摘要的 `accepted` 收讫证据 | 复制发布到 `reading/`，写依据侧车与交接记录 | 0 |
| `already-handed` | 日记已有该证书/端点/编号的交接记录，且阅读文件摘要与依据一致 | 幂等返回原记录，不重新核查、不产生第二份文件 | 0 |
| `blocked` | 实时状态为 `withdrawn`、`superseded`、`expired` 或 `rejected` | 文件留在 `staging/`，把处置原因、撤回事件编号等写入 `yard_dispositions` 与检查记录 | 2 |
| `waiting` | 网络/服务不可达、TLS 或认证查询失败，当前资格无法核查 | 文件不动，记录 `waiting` 检查；恢复连接后重跑即可 | 3 |

服务端变更领取资格（发件撤回、通道修订或停用、过期）后，只要收件端通过在线核查得知该事实，尚未交出的文件就停在暂存区，阅览入口无法打开。已经交出的记录保留交接当时取得的依据：即使之后才收到撤回，`read` 仍可凭冻结的 `basis` 再次打开该文件；后续撤回只作为 `subsequentDisposition` 和处置范围标注，不追溯改写当时依据。

### 阅览入口与三阶段对账

```sh
# 阅览端清单：只列出 reading/ 内有交接记录或依据侧车的报告
node bin/relay.js read --yard yard --journal yard/diary.sqlite

# 值班室离线再次打开一份此前已交接的文件（校验冻结摘要后写出）
node bin/relay.js read --yard yard --journal yard/diary.sqlite \
  --delivery 12 --out reopened/delivery-00000012.bin

# 按路径打开同样只接受 reading/ 内、带匹配 .basis.json 的报告；
# 指向 staging/ 的路径一律以 reading_area_only 拒绝
node bin/relay.js read --yard yard --file yard/reading/delivery-00000012.report \
  --out reopened/delivery-00000012.bin

# 核对每份日记对象的三阶段结果：网络领取记录、本地验证摘要、是否已交阅览端
node bin/relay.js yard status --journal yard/diary.sqlite --yard yard

# 网络恢复后在线扫描全部跟踪对象，固化撤回/改版/过期事实并输出处置范围
node bin/relay.js yard dispositions --journal yard/diary.sqlite --yard yard \
  --address https://127.0.0.1:8443 --cert board.pem --key board.key --ca ca.pem
```

`yard dispositions` 返回的 `scope` 分三组：`handedRetained`（已交出、依据保留；交接后才得知撤回的对象带 `subsequentDisposition` 标注）、`blockedInStaging`（未交出且资格已变，阅览入口不得打开）、`awaitingEligibility`（尚无达可核查状态的结论）。不带 `--address` 与 TLS 参数时，只汇总日记中已经学习到的范围，可在离线时查阅。

### 现场演示

```sh
npm run demo
```

`tools/demo-yard.js` 用 OpenSSL 合成短期证书，在回环地址启动真实 mTLS 交接站，并以 `bin/relay.js` 子进程完成全部收件与交接操作，产物保留在被忽略的 `yard-demo/` 目录。脚本实际演示：三份报告的网络领取与本地验密暂存（其中两份注入收讫中断）、R1/R3 接续交接、R1 重复交接幂等、停服造成短暂失联、失联中离线重开已交接文件、失联中续办暂存件得到 `waiting`（退出码 3）、阅览入口按路径和编号拒绝暂存件、同端口恢复、发件端撤回 R2 与已交接的 R3、`yard dispositions` 查出处置范围、撤回后 R2 `blocked`（退出码 2）而 R3 仍凭原依据打开，最后直接查询日记 SQLite 出示 `collections`、`yard_handovers`、`yard_checks`、`yard_dispositions` 证据。
