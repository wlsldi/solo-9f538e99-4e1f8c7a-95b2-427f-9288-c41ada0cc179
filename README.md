# 设备登记演练：双栈竞速 / 跨族 TLS 会话恢复

本仓库包含两个演练，均可在 `/docs` 中直接调用：

1. **`POST /register`**：设备首次登记双栈竞速（Happy-Eyeballs）；
2. **`POST /docs/rehearsal/cross-family-tls-resumption`**：跨族 TLS 1.2 会话
   恢复演练，供值班员确认一侧网关换钥后是否需要为完整握手预留容量。

## 一、首次登记双栈竞速（`POST /register`）

设备首次登记时，IPv6 可能已连上 TCP、TLS 握手却迟迟未完成。本演练按
Happy-Eyeballs 思路实现设备端登记逻辑，并用 FastAPI 提供本地样例云端：

1. 先拨 **IPv6**；
2. **250ms** 内 IPv6 未通过 TLS 身份校验 → 并行发起 **IPv4** 拨号；
3. IPv6 **提前失败** → 立即拨 IPv4；
4. 自首次拨号起至多等 **2s**，只用**首条通过校验**的连接发**一次**登记
   POST，取消其余尝试、关闭未选中的连接；
5. 两路都未通过校验 → **不发送**登记；
6. 收到完整回执前断线，或开始发送起 **2s** 仍无完整回执 → **结果未知**，
   绝不换路重发。

拨号使用真实 IPv4（`AF_INET`）/ IPv6（`AF_INET6`）套接字；样例云端与
设备端同进程，TLS 证书在启动时现场生成（自签 CA + 正常/名称不符两张
服务器证书，设备端强制证书链与主机名校验）。

## 二、跨族 TLS 会话恢复演练（`POST /docs/rehearsal/cross-family-tls-resumption`）

**用途**：一侧网关换钥后，设备仍持有旧会话票据。值班员需要知道：设备跨到
另一族重连时，实际会发生会话恢复还是完整握手，从而决定是否为完整握手
预留容量。

**固定流程**（每轮独立、可并行）：

1. 本轮在同进程内临时监听 IPv4 与 IPv6 两个真实套接字（临时端口），两族
   起初**共用同一个服务器会话密钥**，证书与监听全程不变；
2. 设备端经真实套接字向 `first_family`（首连 IPv4 或 IPv6）做 **TLS 1.2**
   首次连接，强制**校验证书链与主机名**，并取得服务端下发的**会话票据**；
3. 取得票据后，**只让另一族换钥**（替换该族服务器 TLS 上下文，即换掉旧
   会话票据密钥），**证书和监听保持不变**，首连族密钥不动；
4. 设备端持**同一张旧票据**分别重连两族，逐族报告实际结果：
   `resumed`（会话恢复）、`full_handshake`（完整握手）、
   `connect_failed`（连接失败）；
5. 报告同时给出设备端与样例端两侧的观察（`session_reused`），并核对两族
   重连使用的是否确为首次取得的票据（`session_id_offered` == 票据 ID）。

**探测只做握手**：连上后完成 TLS 握手便关闭，不发送任何应用层数据，也不
占用样例云端端口，因此探测期间仍可调用 `/register`。

### 请求参数

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `device_id` | `dev-0001` | 设备编号 |
| `first_family` | `ipv6` | 首连地址族（原族）：`ipv6` / `ipv4`；另一族随后换钥 |
| `first_family_issue_ticket` | true | 首连族是否下发票据；设为 false 演练「未取得票据」路径 |
| `rotate_other_family` | true | 是否让另一族换钥；false 为对照轮（两族都不换钥） |
| `fail_first_family_resume` | false | 自检用：原族也换钥，演练「原族恢复失败」路径 |
| `handshake_timeout_ms` | 5000 | 单次 TCP 连接 + TLS 握手超时（200–30000） |

### 返回字段（摘要）

| 字段 | 说明 |
| --- | --- |
| `initial.result` / `initial.ticket` | 首次握手结果与票据信息（`has_ticket`、`id_hex` 等） |
| `probes[].family` / `probes[].role` | `first_family`（原族）或 `other_family`（换钥族） |
| `probes[].result` | `resumed` / `full_handshake` / `connect_failed` / `not_attempted` |
| `probes[].server_observed` | 样例端观察：`session_reused`、`key_epoch`（换钥后为 1） |
| `rotation` | 是否/对哪族换钥、证书与监听是否保持不变、两族密钥 epoch、端口 |
| `verdict.can_determine_cross_family_resumption` | 本次结果能否判断跨族恢复能力 |
| `verdict.reserve_full_handshake_capacity` | `true` 建议预留 / `false` 无需 / `null` 无法判断 |
| `verdict.reason` | 无法判断时的具体原因 |
| `warnings` | 自检提示（监听失败、两端判断不一致等） |

### 无法判断的情形

出现以下任一情形时，`can_determine_cross_family_resumption=false` 且
`reserve_full_handshake_capacity=null`，`verdict.reason` 会说明原因：

- **未取得票据**：首连族握手成功但服务端未下发票据（或首连失败）；
- **原族恢复失败**：原族（未换钥族）持同一张旧票据都未能恢复，无法把另一族
  的结果归因于单侧换钥；
- **另一族未换钥或换钥失败**（含对照轮）：未形成「单侧换钥」条件；
- **另一族连接失败**：未观察到会话恢复或完整握手。

### 典型结果

| 场景 | 参数 | 预期 |
| --- | --- | --- |
| 另一族换钥 | 全默认 | 原族 `resumed`，另一族 `full_handshake`，建议预留容量 |
| 首连 IPv4 | `first_family=ipv4` | 先走 IPv4，仅 IPv6 换钥；逐族报告同上（族名对调） |
| 对照轮 | `rotate_other_family=false` | 两族都 `resumed`，不给出容量结论（未换钥） |
| 未取得票据 | `first_family_issue_ticket=false` | 两族 `not_attempted`，说明未取得票据 |
| 原族基线失败 | `fail_first_family_resume=true` | 原族 `full_handshake`，说明基线不成立 |
| 无 IPv6 | 环境不提供 IPv6 | 首连 IPv6 时 `connect_failed` 并说明监听不可用 |

## 启动

### Docker Compose（推荐）

```bash
docker compose up --build
```

### 本地

```bash
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

打开 <http://localhost:8000/docs>：在 `POST /register` 中填写设备编号并设置
两路样例端的 TLS 握手延时、证书名称不符、收齐登记后断开；在
`POST /docs/rehearsal/cross-family-tls-resumption` 中选择首连地址族并调用。

### 自测

```bash
python tests/smoke_cross_family_resumption.py
```

覆盖首连两族、未取得票据、原族基线失败、对照轮、并发两轮、报告可序列化
等场景（需要本机 IPv4/IPv6 回环；无 IPv6 时相关断言自动跳过）。

## 请求参数（POST /register）

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `device_id` | `dev-0001` | 设备编号 |
| `ipv6_handshake_delay_ms` | 0 | IPv6 样例端 TLS 握手延时（毫秒） |
| `ipv4_handshake_delay_ms` | 0 | IPv4 样例端 TLS 握手延时（毫秒） |
| `ipv6_cert_mismatch` | false | IPv6 样例端使用名称不符的证书 |
| `ipv4_cert_mismatch` | false | IPv4 样例端使用名称不符的证书 |
| `ipv6_disconnect_after_receipt` | false | IPv6 样例端收齐登记后断开（不回执） |
| `ipv4_disconnect_after_receipt` | false | IPv4 样例端收齐登记后断开（不回执） |

## 返回字段（POST /register）

| 字段 | 说明 |
| --- | --- |
| `attempts[].start_ms` | 各路相对首次拨号的起始毫秒数（未发起为 null） |
| `attempts[].dial` / `attempts[].handshake` | 各路拨号 / 握手结果（`ok`、`fail: …`、`cancelled`、`not_attempted`） |
| `winner_family` | 胜出地址族（`ipv6` / `ipv4` / null） |
| `registration` | 登记结果：`success` / `not_sent` / `unknown`（结果未知） |
| `server_received_total` | 样例端实收的本次登记次数（按 `run_id` 统计，验证只发一次） |
| `server_received_by_family` | 实收次数按地址族拆分 |

## 典型演练场景（POST /register）

| 场景 | 参数 | 预期 |
| --- | --- | --- |
| 正常 | 全默认 | IPv6 直通，IPv4 不发起，`success`，实收 1 次 |
| IPv6 握手慢 | `ipv6_handshake_delay_ms=800` | 250ms 处并行拨 IPv4，IPv4 胜出，IPv6 被取消 |
| IPv6 证书名称不符 | `ipv6_cert_mismatch=true` | IPv6 立即失败、立即拨 IPv4，IPv4 胜出 |
| 两路证书都不符 | 两个 `cert_mismatch=true` | `not_sent`，实收 0 次 |
| 胜出后断线 | `ipv6_handshake_delay_ms=800` + `ipv4_disconnect_after_receipt=true` | IPv4 胜出但无回执，`unknown`，实收 1 次，**不重发** |
| 两路握手都超窗 | 两路延时均 `3000` | 2s 校验窗口耗尽，`not_sent`，实收 0 次 |

## 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `SAMPLE_PORT` | `9443` | 样例云端监听端口（两族同端口、独立套接字） |
| `V6_TARGET` / `V4_TARGET` | `::1` / `127.0.0.1` | 设备端拨号目标地址 |
| `BIND_V6` / `BIND_V4` | `::` / `0.0.0.0` | 样例云端与跨族演练监听的绑定地址 |

> 跨族演练的两族监听使用 `BIND_V6` / `BIND_V4` 与临时端口，不与样例云端
> 的 `SAMPLE_PORT` 冲突；拨号目标为 `V6_TARGET` / `V4_TARGET`。
>
> 若运行环境完全无 IPv6，IPv6 监听/拨号会立即失败，`/register` 演练自动
> 退化为「IPv6 提前失败 → 立即拨 IPv4」路径；跨族演练会报告 IPv6 连接
> 失败并说明无法判断，接口照常返回。

