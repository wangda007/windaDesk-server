# 远程连接控制机制总览

本文档梳理了系统中所有控制「设备是否能建立远程连接」的检查层，按连接流程顺序排列。

---

## 连接流程概览

```
客户端 A (控制端)                    hbbs (信令)                     客户端 B (被控端)
     │                                │                                │
     │── PunchHoleRequest ──────────► │                                │
     │   (携带 token, licence_key)    │                                │
     │                                │                                │
     │                          ┌─────┴─────┐                          │
     │                          │  6层安全检查 │                         │
     │                          └─────┬─────┘                          │
     │                                │                                │
     │                                │── (如果通过) ───────────────► │
     │                                │                                │
     │                          ┌─────┴─────┐                          │
     │                          │   hbbr     │                         │
     │                          │  2层安全检查 │                         │
     │                          └─────┬─────┘                          │
     │◄─────── 中继连接建立 ──────────┤──────── 中继连接建立 ──────────►│
```

---

## 一、hbbs 信令服务器检查链（6层）

当客户端发起 `PunchHoleRequest` 时，hbbs 按以下顺序逐层检查，任一层失败则**立即拒绝连接**：

### 第1层：Key 校验
- **配置文件**：hbbs 启动时的 `-k` 参数或自动生成的 key
- **检查逻辑**：`ph.licence_key != key`
- **拒绝提示**：`LICENSE_MISMATCH`（客户端显示 key 不匹配）
- **代码位置**：`rendezvous_server.rs` → `handle_punch_hole_request()`

### 第2层：License 授权校验
- **配置文件**：`./data/license.cache`（由 Java API 写入）
- **检查逻辑**：`license::validate()` — 公钥验签 + 租约有效期检查
- **拒绝提示**：`"System not authorized: {具体原因}"`
- **代码位置**：`rendezvous_server.rs` → `license::validate()`

### 第3层：强制登录检查（MUST_LOGIN）
- **配置文件**：`security.conf` → `must_login = Y`
- **检查逻辑**：`security_config::must_login()` 且 `ph.token.is_empty()`
- **拒绝提示**：`"Connection failed, please login first!"`
- **代码位置**：`rendezvous_server.rs`

### 第4层：JWT Token 验证
- **配置**：环境变量 `RUSTDESK_API_JWT_KEY`
- **检查逻辑**：`jwt::verify_token(&ph.token)` — 验证签名、过期时间
- **拒绝提示**：
  - Token 过期：`"Token expired, please log out and log back in!"`
  - 签名无效：`"Token signature invalid, please re-login!"`
  - 其他错误：`"Token error, please log out and log back in!"`
- **代码位置**：`jwt.rs` → `verify_token()`

### 第5层：用户远程权限检查（check-remote）
- **配置**：`security.conf` → `check_remote_permission = Y`
- **调用方式**：hbbs → HTTP POST → Java API `/api/check-remote`
- **检查逻辑**（按用户 ID 查询，检查**控制端用户**）：

| 检查项 | 条件 | 错误码 | 客户端提示 |
|--------|------|--------|-----------|
| 封禁检查 | `is_banned = true` | `AccountBanned` | 账号已被封禁 |
| 账号状态 | `status = disabled` | `UserDisabled` | 账号已被禁用 |
| 注册审核 | `register_status != approved` | `AccountNotApproved` | 账号审核未通过 |
| 管理员 | `user_type = 0` | — | **始终允许** |
| 计时用户 | `user_type = 2 且 time_balance <= 0` | `TimeExpired` | 时间已耗尽，请充值后继续使用 |
| 普通用户 | `user_type = 1 且 can_remote = false` | `RemoteDisabled` | 远程连接已被管理员禁用 |

- **代码位置**：
  - hbbs 端：`jwt.rs` → `check_user_remote_permission()`
  - Java 端：`ApiLoginController.java` → `checkRemote()`

### 第6层：设备状态检查（check-peer-status）
- **调用方式**：hbbs → HTTP POST → Java API `/api/check-peer-status`
- **检查逻辑**（按设备 ID 查询，同时检查**被控端**和**控制端**设备）：

| 检查项 | 检查对象 | 条件 | 客户端提示 |
|--------|---------|------|-----------|
| 设备禁用 | 被控端设备 | `peer.disabled = true` | Target device is disabled |
| 设备禁用 | 控制端设备 | `peer.disabled = true` | Source device is disabled |
| 用户封禁 | 被控端设备所属用户 | `user.is_banned = true` | Account is banned |
| 计时余额 | 被控端设备所属用户 | `user_type=2 且 time_balance<=0` | 时间已耗尽，请充值后继续使用 |
| 远程权限 | 被控端设备所属用户 | `user_type=1 且 can_remote=false` | Remote connection disabled |
| 用户封禁 | 控制端设备所属用户 | （同上） | （同上） |
| 计时余额 | 控制端设备所属用户 | （同上） | （同上） |
| 远程权限 | 控制端设备所属用户 | （同上） | （同上） |

- **代码位置**：
  - hbbs 端：`jwt.rs` → `check_peer_status()`
  - Java 端：`ApiLoginController.java` → `checkPeerStatus()` + `checkDeviceOwnerPermission()`

---

## 二、hbbr 中继服务器检查链（2层）

当连接通过 hbbs 建立后，数据流量经 hbbr 中继时还有额外检查：

### 第1层：Key 校验
- **检查逻辑**：`rf.licence_key != key`
- **代码位置**：`relay_server.rs` → `make_pair_()`

### 第2层：License 授权校验
- **检查逻辑**：`license::validate()`
- **代码位置**：`relay_server.rs` → `make_pair_()`

---

## 三、Java API 层面检查（辅助层）

Java API 本身也有拦截器，保护管理接口不被非法调用：

### LicenseInterceptor
- **检查**：系统是否已激活（License 有效）
- **拦截路径**：`/api/**`（白名单除外）
- **代码位置**：`LicenseInterceptor.java`

### AdminAuthInterceptor
- **检查**：管理员登录态（JWT）
- **拦截路径**：`/api/admin/**`（登录/注册等除外）

### ApiAuthInterceptor
- **检查**：客户端 API 登录态（JWT）
- **拦截路径**：`/api/**`（心跳/版本等除外）

---

## 四、计时用户专项控制

计时用户 (`user_type = 2`) 有独立的时间管控体系：

| 机制 | 说明 | 触发时机 |
|------|------|---------|
| 心跳扣费 | 每次设备心跳按实际间隔秒数扣减 `time_balance` | 客户端心跳 (`/api/heartbeat`) |
| 余额检查 | `time_balance <= 0` 时拒绝新连接 | 新连接建立时 (第5层+第6层) |
| 防超扣 | CAS 乐观锁 (`last_charged_at`) 防止多设备并发双扣 | 心跳扣费时 |
| 上限防护 | 单次心跳最大扣费 120 秒，防离线后重连一次性扣大量 | 心跳扣费时 |
| 离线清理 | 设备全部离线超过 2 分钟后重置 `last_charged_at` | 定时任务 (`TimeDeductScheduler`) |
| WebSocket 推送 | 每 5 秒推送实时余额到前端 | 后台页面 (`TimeBalancePushService`) |

---

## 五、总结：完整检查层数

```
┌─────────────────────────────────────────────────────────────┐
│                    hbbs 信令检查 (6层)                        │
│                                                             │
│  ① Key 校验                                                 │
│  ② License 授权校验                                          │
│  ③ 强制登录 (MUST_LOGIN)                                     │
│  ④ JWT Token 验证                                           │
│  ⑤ 用户远程权限 (check-remote)                               │
│     → 封禁 / 禁用 / 审核 / 管理员 / 计时余额 / can_remote      │
│  ⑥ 设备状态 (check-peer-status)                              │
│     → 设备禁用 + 设备所属用户的封禁/计时余额/can_remote          │
├─────────────────────────────────────────────────────────────┤
│                    hbbr 中继检查 (2层)                        │
│                                                             │
│  ① Key 校验                                                 │
│  ② License 授权校验                                          │
├─────────────────────────────────────────────────────────────┤
│                    Java API 拦截器 (3层)                      │
│                                                             │
│  ① License 拦截器                                            │
│  ② 管理员认证拦截器                                           │
│  ③ API 认证拦截器                                            │
└─────────────────────────────────────────────────────────────┘
```

**共计 11 层安全检查**，其中直接影响「设备能否远程连接」的核心检查为 **hbbs 的 6 层** + **hbbr 的 2 层** = **8 层**。

---

## 六、配置文件对照

| 配置项 | 文件/位置 | 默认值 | 说明 |
|--------|----------|--------|------|
| `must_login` | `security.conf` | `Y` | 是否强制登录 |
| `check_remote_permission` | `security.conf` | `Y` | 是否检查远程权限 |
| `RUSTDESK_API_JWT_KEY` | 环境变量 | 空 | JWT 签名密钥 |
| `RUSTDESK_API_SERVER` | 环境变量 | `http://127.0.0.1:21114` | Java API 地址 |
| License 缓存 | `./data/license.cache` | — | 授权缓存文件 |
