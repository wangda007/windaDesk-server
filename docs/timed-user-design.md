# 计时用户功能 - 设计方案 v1.0

> 在现有超级管理员/普通用户基础上，新增「计时用户」类型，通过远程控制在线时长计费，支持支付宝扫码充值，同时新增注册审核机制。

---

## 一、需求确认清单

| # | 需求 | 说明 |
|---|------|------|
| 1 | 新增用户类型 | 超级管理员(0) / 普通用户(1) / 计时用户(2) |
| 2 | 自注册默认类型 | 注册页注册 → 计时用户，默认 6 分钟免费（一次性） |
| 3 | 后台创建用户 | 管理员可选择用户类型，计时用户也默认 6 分钟 |
| 4 | 注册审核 | 注册页注册的用户需超级管理员审核通过才生效；后台添加的无需审核 |
| 5 | 远程控制权限 | 管理员→始终允许；普通用户→can_remote 开关；计时用户→余额>0 自动允许 |
| 6 | 管理员禁止权限 | 超级管理员可对任何用户（含计时用户）强制禁止远程（封禁恶意号） |
| 7 | 计时精度 | 定时任务每 30 秒扫描一次活跃会话并扣费 |
| 8 | 余额耗尽处理 | 正在远控中余额耗尽 → 给 1 分钟缓冲（60秒宽限期） |
| 9 | 充值方式 | 用户扫码支付（展示管理员的支付宝收款码），以 30 分钟为倍数，每 30 分钟 ¥0.5 |
| 10 | 手动充值 | 仅超级管理员可直接给计时用户加时间（不经过支付） |
| 11 | 设备数限制 | 默认每用户 3 台设备 |
| 12 | 计时基准 | 以用户在线远程控制使用时间为准（非登录时间） |
| 13 | 注册邮件通知 | 有新用户注册申请时，通过 QQ 邮箱通知超级管理员 |

---

## 二、架构总览

```
┌──────────────────────────────────────────────────────────────────┐
│                        前端 (api-web)                            │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐           │
│  │ 用户管理  │ │ 注册审核  │ │ 计时中心  │ │ 个人中心  │           │
│  │ (改造)   │ │ (新增)   │ │ (新增)   │ │ (改造)   │           │
│  └────┬─────┘ └────┬─────┘ └────┬─────┘ └────┬─────┘           │
│       │            │            │            │                  │
└───────┼────────────┼────────────┼────────────┼──────────────────┘
        │            │            │            │
        ▼            ▼            ▼            ▼
┌──────────────────────────────────────────────────────────────────┐
│                       后端 (api-java)                            │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐             │
│  │ UserService   │ │ TimeService   │ │ AuditService  │             │
│  │ (改造)       │ │ (新增)       │ │ (改造)       │             │
│  └──────┬───────┘ └──────┬───────┘ └──────┬───────┘             │
│         │   ┌────────────┤                │                     │
│         │   │ ScheduledTask (30s)         │                     │
│         │   │ 扫描活跃会话 → 扣费          │                     │
│         ▼   ▼                             ▼                     │
│  ┌───────────────────────────────────────────────┐              │
│  │              MySQL 数据库                      │              │
│  │  users | time_sessions | time_orders           │              │
│  └───────────────────────────────────────────────┘              │
└──────────────────────────────────────────────────────────────────┘
        │
        ▼  check-remote API
┌──────────────┐
│    hbbs      │  → 判断用户是否可远控
└──────────────┘
```

---

## 三、数据库设计

### 3.1 users 表改造（新增字段）

```sql
ALTER TABLE users ADD COLUMN user_type INT DEFAULT 1
    COMMENT '用户类型: 0=超级管理员, 1=普通用户, 2=计时用户';

ALTER TABLE users ADD COLUMN time_balance INT DEFAULT 0
    COMMENT '剩余秒数(仅计时用户有效)';

ALTER TABLE users ADD COLUMN is_banned TINYINT(1) DEFAULT 0
    COMMENT '是否被封禁(管理员强制禁止远程): 0=正常, 1=封禁';

ALTER TABLE users ADD COLUMN register_status TINYINT DEFAULT 1
    COMMENT '注册审核状态: 0=待审核, 1=已通过, 2=已拒绝';
```

**字段说明：**

| 字段 | 类型 | 默认值 | 说明 |
|------|------|--------|------|
| `user_type` | INT | 1 | 0=超级管理员, 1=普通用户, 2=计时用户 |
| `time_balance` | INT | 0 | 剩余可用秒数（仅计时用户） |
| `is_banned` | TINYINT | 0 | 管理员封禁标记，封禁后无论什么类型都不能远控 |
| `register_status` | TINYINT | 1 | 注册审核：0=待审核, 1=已通过, 2=已拒绝 |

> **注意**：`is_admin` 字段保留向后兼容，当 `user_type=0` 时 `is_admin=true`。

### 3.2 新增表：time_sessions（计时会话）

追踪每次远程控制的实际使用时长：

```sql
CREATE TABLE IF NOT EXISTS time_sessions (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL            COMMENT '发起远控的用户ID',
    conn_id BIGINT                     COMMENT '关联 audit_conns.conn_id',
    from_peer VARCHAR(100)             COMMENT '控制端设备ID',
    to_peer VARCHAR(100)               COMMENT '被控端设备ID',
    start_time BIGINT NOT NULL         COMMENT '会话开始时间(epoch秒)',
    end_time BIGINT                    COMMENT '会话结束时间(epoch秒)',
    last_deducted_at BIGINT NOT NULL   COMMENT '上次扣费时间(epoch秒)',
    total_deducted INT DEFAULT 0       COMMENT '本次会话累计已扣除秒数',
    status TINYINT DEFAULT 0           COMMENT '0=进行中, 1=正常结束, 2=超时关闭',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_user_id (user_id),
    INDEX idx_status (status),
    INDEX idx_conn_id (conn_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='计时用户远控会话表';
```

### 3.3 新增表：time_orders（充值订单）

```sql
CREATE TABLE IF NOT EXISTS time_orders (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL            COMMENT '用户ID',
    order_no VARCHAR(64) NOT NULL      COMMENT '系统订单号',
    time_amount INT NOT NULL           COMMENT '购买秒数(1800的倍数)',
    amount INT NOT NULL                COMMENT '金额(分), 1800秒=50分',
    status TINYINT DEFAULT 0           COMMENT '0=待支付, 1=已支付, 2=已取消, 3=管理员充值',
    pay_type VARCHAR(20)               COMMENT '支付类型: alipay/admin',
    alipay_trade_no VARCHAR(64)        COMMENT '支付宝交易号',
    remark VARCHAR(255)                COMMENT '备注(管理员充值时填写)',
    paid_at DATETIME                   COMMENT '支付/充值时间',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE INDEX uk_order_no (order_no),
    INDEX idx_user_id (user_id),
    INDEX idx_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='计时充值订单表';
```

---

## 四、用户类型与权限矩阵

### 4.1 远程控制权限判断逻辑（check-remote）

```
check-remote(user) {
    // 第一层：封禁检查（最高优先级）
    if (user.is_banned == true)
        return DENIED  // "账号已被封禁"

    // 第二层：账号状态检查
    if (user.status != ENABLED)
        return DENIED  // "账号已禁用"

    // 第三层：注册审核检查
    if (user.register_status != 1)
        return DENIED  // "账号待审核"

    // 第四层：按用户类型判断
    switch (user.user_type) {
        case 0: // 超级管理员
            return ALLOWED

        case 1: // 普通用户
            return user.can_remote ? ALLOWED : DENIED

        case 2: // 计时用户
            return user.time_balance > 0 ? ALLOWED : DENIED
                   // 余额>0允许, =0拒绝
    }
}
```

### 4.2 用户管理页面的「允许远程」列显示逻辑

| 用户类型 | 允许远程列显示 | 可操作性 |
|----------|--------------|---------|
| 超级管理员 | 始终显示"✓" | 不可切换 |
| 普通用户 | Switch 开关 | 管理员可切换 |
| 计时用户 | 显示"按余额"（标签） + 剩余时间 | 不可切换，由余额自动决定 |
| 任何被封禁用户 | 显示"已封禁"（红色标签） | 管理员可解封 |

---

## 五、计时扣费机制（核心流程）

### 5.1 会话生命周期

```
                 audit/conn
                 action=new
                    │
                    ▼
        ┌─── from_peer 查 peers 表 ───┐
        │    找到 user_id              │
        │    user.user_type == 2?      │
        │         │                    │
        │    YES  │           NO → 走原有逻辑
        │         ▼
        │    time_balance > 0?
        │    YES → 创建 time_session
        │          start_time = now
        │          last_deducted_at = now
        │    NO  → 返回拒绝（余额不足）
        │
        │         ▼
        │    ┌── 定时任务(每30秒) ──┐
        │    │                      │
        │    │  遍历 status=0 的     │
        │    │  time_sessions       │
        │    │                      │
        │    │  delta = now -        │
        │    │    last_deducted_at   │
        │    │                      │
        │    │  user.time_balance   │
        │    │    -= delta          │
        │    │                      │
        │    │  session              │
        │    │    .last_deducted_at  │
        │    │    = now              │
        │    │    .total_deducted    │
        │    │    += delta           │
        │    │                      │
        │    │  if balance <= 0:    │
        │    │    进入缓冲期(60s)    │
        │    │    balance = -60     │
        │    │                      │
        │    │  if balance <= -60:  │
        │    │    标记会话超时关闭    │
        │    │    balance = 0       │
        │    └──────────────────────┘
        │
        │         ▼
        │    audit/conn
        │    action=close
        │         │
        │         ▼
        │    最终扣除 (now - last_deducted_at)
        │    关闭 time_session (status=1)
        │    保证 balance 不低于 0
        └─────────────────────────────
```

### 5.2 余额耗尽 + 1 分钟缓冲

```
time_balance 变化轨迹:

  360s ─────────────────────┐
                            │ 正常扣费
  60s  ─────────────────────┤
                            │
  0s   ─ ─ ─ ─ ─ ─ ─ ─ ─ ─┤ ← 余额耗尽，进入缓冲
                            │   前端弹出提示: "余额已耗尽，1分钟后将断开"
  -60s ─ ─ ─ ─ ─ ─ ─ ─ ─ ─┤ ← 缓冲期结束
                            │   关闭会话，余额归零
  0s   ─────────────────────┘   后续新连接被拒绝
```

**实现方式**：
- `time_balance` 允许出现负值（最低 -60）
- 当 `time_balance <= 0 && time_balance > -60`：缓冲期，前端显示倒计时警告
- 当 `time_balance <= -60`：定时任务强制关闭会话，将 `time_balance` 设为 0
- `check-remote` 在 `time_balance <= 0` 时拒绝**新连接**，但不影响缓冲期内的现有连接

---

## 六、注册审核模块

### 6.1 注册流程改造

```
现有流程：
  注册页提交 → 邮箱验证码 → 创建用户(status=registerStatus) → 返回登录信息

新流程：
  注册页提交 → 邮箱验证码 → 创建用户(register_status=0, user_type=2, time_balance=360)
             → 返回提示: "注册申请已提交，请等待管理员审核"
             → 用户不能登录（register_status=0 的用户登录时被拦截）

管理员后台审核：
  审核列表 → 查看待审核用户 → 通过/拒绝
  通过: register_status=0→1, status=1
  拒绝: register_status=0→2
```

### 6.2 注册审核邮件通知

当用户通过注册页提交注册申请后，系统自动发送邮件通知超级管理员：

```
触发时机：注册接口创建用户(register_status=0)成功后

收件人：  配置项 app.admin-email (默认复用 spring.mail.username = 2764814198@qq.com)
发件人：  spring.mail.username (2764814198@qq.com)

邮件内容：
┌─────────────────────────────────────────────┐
│ 主题: [RustDesk] 新用户注册审核通知           │
│                                             │
│ 管理员您好，                                 │
│                                             │
│ 有新用户提交了注册申请，请及时审核：            │
│                                             │
│   用户名：test_user                          │
│   邮  箱：test@example.com                   │
│   注册时间：2026-03-06 12:00:00              │
│                                             │
│ 请登录管理后台进行审核：                       │
│ http://your-domain/#/user/pending            │
│                                             │
│ --                                          │
│ RustDesk 远程桌面管理系统                     │
└─────────────────────────────────────────────┘
```

**实现方式**：复用现有 `EmailService`，新增 `sendRegistrationNotify(User user)` 方法，注册成功后异步发送（`@Async`），发送失败仅记录日志不影响注册流程。

### 6.3 审核对登录的影响

| register_status | 含义 | 能否登录后台 | 能否远控 |
|----------------|------|------------|---------|
| 0 | 待审核 | ❌ 提示"账号待审核" | ❌ |
| 1 | 已通过 | ✅ | 按用户类型判断 |
| 2 | 已拒绝 | ❌ 提示"注册被拒绝" | ❌ |

### 6.4 后台添加用户

管理员通过后台添加的用户：`register_status` 直接设为 1（已通过），无需审核，不触发邮件通知。

---

## 七、支付宝扫码支付流程

### 7.1 流程说明

采用**扫码支付**模式：管理员在后台配置自己的支付宝收款码，用户购买时展示该二维码。

```
  用户操作                          系统操作
    │                                │
    ├─ 选择购买时长(30分钟倍数) ──────►├─ 创建待支付订单(status=0)
    │                                │   生成订单号
    ├─ 看到支付宝收款码 ◄────────────├─ 展示管理员收款码
    │  + 应付金额 + 订单号            │   + 金额 + 订单号
    │                                │
    ├─ 打开支付宝扫码支付             │
    │                                │
    ├─ 支付完成后                     │
    │  输入支付宝交易号 ─────────────►├─ 记录交易号
    │                                │   标记订单状态=待确认
    │                                │
    │                          管理员操作：
    │                                ├─ 查看待确认订单列表
    │                                ├─ 核实支付宝到账
    │                                ├─ 确认订单 → 充值时间
    │                                │   order.status=1
    │                                │   user.time_balance += time_amount
    │                                │
    ├─ 页面轮询/刷新 ◄───────────────├─ 用户看到余额增加
    │  看到充值成功                   │
```

### 7.2 订单状态流转

```
0 (待支付) ──► 用户提交交易号 ──► 4 (待确认) ──► 管理员确认 ──► 1 (已支付/已充值)
    │                                │
    │                                └──► 管理员拒绝 ──► 2 (已取消)
    │
    └──► 超时未支付(24h) ──► 2 (已取消)

3 (管理员直接充值) ── 管理员在用户管理页直接加时间
```

| status | 含义 | 说明 |
|--------|------|------|
| 0 | 待支付 | 用户创建了订单但还没提交交易号 |
| 1 | 已完成 | 管理员确认到账，时间已充值 |
| 2 | 已取消 | 超时或管理员拒绝 |
| 3 | 管理员充值 | 管理员直接加时间（不经过支付） |
| 4 | 待确认 | 用户已提交交易号，等管理员确认 |

### 7.3 价格体系

| 时长 | 价格 |
|------|------|
| 30 分钟 | ¥0.5 |
| 60 分钟 | ¥1.0 |
| 90 分钟 | ¥1.5 |
| ... | 以 30 分钟为倍数递增 |

---

## 八、后端 API 设计

### 8.1 现有接口改造

| 接口 | 改动 |
|------|------|
| `POST /api/check-remote` | 加入 user_type / is_banned / register_status 判断 |
| `POST /api/audit/conn` | action=new 时为计时用户创建 time_session；action=close 时关闭 |
| `POST /api/admin/user/create` | 新增 user_type 参数，计时用户自动设 time_balance=360 |
| `POST /api/admin/user/update` | 新增 user_type / is_banned 参数 |
| `GET /api/admin/user/list` | 返回新字段 user_type / time_balance / is_banned / register_status |
| `POST /api/admin/user/register` | 注册用户 register_status=0, user_type=2, time_balance=360 |
| `POST /api/login` (webadmin) | 登录时检查 register_status，待审核/已拒绝不允许登录 |

### 8.2 新增接口 - 注册审核（管理端）

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/admin/user/pending-list` | 待审核用户列表（分页） |
| POST | `/api/admin/user/approve` | 审核通过 `{id}` |
| POST | `/api/admin/user/reject` | 审核拒绝 `{id, reason?}` |

### 8.3 新增接口 - 计时管理（管理端）

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/api/admin/time/add-balance` | 手动充值 `{user_id, seconds, remark}` |
| GET | `/api/admin/time/sessions` | 查看计时会话记录（分页，支持按用户筛选） |
| GET | `/api/admin/time/orders` | 查看充值订单列表（分页，支持按状态筛选） |
| POST | `/api/admin/time/confirm-order` | 确认订单到账 `{order_id}` |
| POST | `/api/admin/time/reject-order` | 拒绝订单 `{order_id, reason?}` |

### 8.4 新增接口 - 计时中心（用户端）

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/admin/time/my-balance` | 查询当前余额 + 活跃会话信息 |
| POST | `/api/admin/time/create-order` | 创建充值订单 `{minutes}` (30的倍数) |
| POST | `/api/admin/time/submit-trade-no` | 提交支付宝交易号 `{order_id, trade_no}` |
| GET | `/api/admin/time/my-orders` | 我的充值记录（分页） |
| GET | `/api/admin/time/my-sessions` | 我的使用记录（分页） |
| GET | `/api/admin/time/qrcode` | 获取支付宝收款码配置 |

### 8.5 定时任务

```java
@Scheduled(fixedRate = 30000) // 每30秒
public void deductTimedSessions() {
    // 1. 查询所有 status=0 的 time_sessions
    // 2. 对每个会话:
    //    - 计算 delta = now - last_deducted_at
    //    - user.time_balance -= delta
    //    - session.total_deducted += delta
    //    - session.last_deducted_at = now
    //    - 如果 time_balance <= -60: 关闭会话, balance=0
    // 3. 批量更新数据库
}
```

---

## 九、前端页面设计

### 9.1 用户管理页面改造 (`views/user/index.vue`)

**列表新增列：**

```
| ID | 用户名 | 邮箱 | 昵称 | 用户类型 | 状态 | 允许远程 | 剩余时间 | 封禁 | 设备数 | 备注 | 操作 |
```

- **用户类型列**：Tag 标签显示
  - 超级管理员 → 红色 `danger`
  - 普通用户 → 蓝色 `primary`
  - 计时用户 → 橙色 `warning`
- **剩余时间列**：仅计时用户显示，格式 `Xh Xm Xs`
- **封禁列**：Switch 开关（仅超级管理员可操作）
- **允许远程列**：
  - 计时用户 → 显示 `"按余额"` 标签，不可切换
  - 普通用户 → Switch 开关
  - 管理员 → 显示 `"始终允许"` 标签

**操作列新增：**
- 计时用户增加「充值」按钮（弹窗输入秒数）

### 9.2 用户编辑页面改造 (`views/user/edit.vue`)

新增表单项：
- **用户类型**：Radio 选择（超级管理员/普通用户/计时用户）
- 当选择「计时用户」时，显示初始余额字段（默认 360 秒）

### 9.3 注册审核页面（新增 `views/user/pending.vue`）

```
┌─────────────────────────────────────────────────────┐
│  注册审核                                [刷新]      │
├─────────────────────────────────────────────────────┤
│ ID │ 用户名 │ 邮箱 │ 注册时间 │ 操作              │
│  5 │ test1  │ ...  │ 2026-.. │ [通过] [拒绝]     │
│  6 │ test2  │ ...  │ 2026-.. │ [通过] [拒绝]     │
├─────────────────────────────────────────────────────┤
│                  < 1 2 3 >                          │
└─────────────────────────────────────────────────────┘
```

路由：`/user/pending` ，菜单：系统管理 → 注册审核

### 9.4 个人中心改造 (`views/my/info.vue`)

计时用户登录后在个人中心显示：

```
┌──────────────────────────────────┐
│  ⏱ 计时余额                      │
│                                  │
│    ██████████░░░░  6:00          │
│    剩余 6 分 0 秒                 │
│                                  │
│    [购买时间]                     │
│                                  │
│  当前状态: 无活跃会话              │
└──────────────────────────────────┘
```

活跃远控中时：

```
┌──────────────────────────────────┐
│  ⏱ 计时余额                      │
│                                  │
│    ██░░░░░░░░░░░░  1:23          │
│    剩余 1 分 23 秒 (使用中...)     │
│                                  │
│    ⚠ 余额不足，请及时充值          │
│                                  │
│    [购买时间]  [使用记录]          │
└──────────────────────────────────┘
```

余额耗尽缓冲期：

```
┌──────────────────────────────────┐
│  ⚠ 余额已耗尽                    │
│                                  │
│    远程控制将在 45 秒后断开        │
│    请立即充值以继续使用            │
│                                  │
│    [立即充值]                     │
└──────────────────────────────────┘
```

### 9.5 购买时间页面（新增 `views/time/purchase.vue`）

```
┌──────────────────────────────────────────────────┐
│  购买远控时间                                      │
│                                                  │
│  当前余额: 0 分 0 秒                               │
│                                                  │
│  选择时长:                                         │
│  ┌────────┐ ┌────────┐ ┌────────┐ ┌────────┐    │
│  │ 30分钟  │ │ 60分钟  │ │ 90分钟  │ │ 自定义  │    │
│  │  ¥0.5  │ │  ¥1.0  │ │  ¥1.5  │ │  ...   │    │
│  └────────┘ └────────┘ └────────┘ └────────┘    │
│                                                  │
│  应付金额: ¥0.5                                    │
│  订单号: RD20260306114000001                       │
│                                                  │
│  ┌─────────────────────┐                         │
│  │                     │                         │
│  │  [支付宝收款码图片]   │                         │
│  │                     │                         │
│  └─────────────────────┘                         │
│  请使用支付宝扫码支付上述金额                        │
│                                                  │
│  支付完成后，请输入支付宝交易号:                      │
│  ┌──────────────────────────┐                    │
│  │                          │  [提交]             │
│  └──────────────────────────┘                    │
│                                                  │
│  提交后请等待管理员确认到账                          │
└──────────────────────────────────────────────────┘
```

### 9.6 充值订单管理（管理端，新增 `views/time/orders.vue`）

```
┌──────────────────────────────────────────────────────────────┐
│  充值订单管理                     [状态筛选 ▼] [刷新]          │
├──────────────────────────────────────────────────────────────┤
│ 订单号 │ 用户 │ 时长 │ 金额 │ 交易号 │ 状态 │ 时间 │ 操作    │
│ RD...  │ u1   │ 30m  │ ¥0.5 │ 2026.. │ 待确认│ ...  │[确认][拒绝]│
│ RD...  │ u2   │ 60m  │ ¥1.0 │ 2026.. │ 已完成│ ...  │ -        │
└──────────────────────────────────────────────────────────────┘
```

路由：`/time/orders` ，菜单：系统管理 → 充值订单

---

## 十、路由与菜单规划

### 新增路由

```javascript
// 系统管理下新增
{
    path: 'pending',
    name: 'UserPending',
    meta: { title: '注册审核', icon: 'DocumentChecked' },
    component: () => import('@/views/user/pending.vue'),
},
{
    path: '/timeOrders',
    name: 'TimeOrders',
    meta: { title: '充值订单', icon: 'Wallet' },
    component: () => import('@/views/time/orders.vue'),
},

// 「我的」下新增
{
    path: 'time',
    name: 'MyTime',
    meta: { title: '计时中心', icon: 'Timer' },
    component: () => import('@/views/time/purchase.vue'),
},
```

### 菜单结构

```
📊 Dashboard
👤 我的
  ├── 个人信息
  ├── 我的设备
  ├── 登录日志
  └── ⏱ 计时中心 (仅计时用户可见)
⚙ 系统管理 (仅管理员可见)
  ├── 设备管理
  ├── 用户管理
  ├── 📋 注册审核 (新增，显示待审核数量角标)
  ├── 🔑 Token 管理
  ├── 📜 登录日志
  ├── 📝 连接审计
  ├── 💰 充值订单 (新增)
  └── 🔐 License 管理
```

---

## 十一、后端文件清单

### 新增文件

| 文件路径 | 说明 |
|----------|------|
| `entity/TimeSession.java` | 计时会话实体 |
| `entity/TimeOrder.java` | 充值订单实体 |
| `mapper/TimeSessionMapper.java` | 计时会话 Mapper |
| `mapper/TimeOrderMapper.java` | 充值订单 Mapper |
| `service/TimeService.java` | 计时核心逻辑（扣费、充值、订单管理） |
| `scheduler/TimeDeductScheduler.java` | 定时扣费任务（每30秒） |
| `controller/admin/AdminTimeController.java` | 管理端：充值订单管理、手动充值 |
| `controller/admin/AdminUserController.java` (改造) | 新增审核接口 |

### 改造文件

| 文件路径 | 改动 |
|----------|------|
| `entity/User.java` | 新增 userType, timeBalance, isBanned, registerStatus 字段 |
| `service/UserService.java` | register() 设置默认计时用户；login 检查审核状态 |
| `service/EmailService.java` | 新增 sendRegistrationNotify() 方法 |
| `controller/api/ApiLoginController.java` | check-remote 逻辑改造 |
| `controller/api/ApiAuditController.java` | conn 事件触发计时会话 |
| `resources/db/schema.sql` | 新增表 + ALTER 语句 |
| `config/AppConfig.java` | 新增支付宝收款码、管理员通知邮箱等配置项 |

---

## 十二、前端文件清单

### 新增文件

| 文件路径 | 说明 |
|----------|------|
| `views/user/pending.vue` | 注册审核列表页 |
| `views/time/purchase.vue` | 用户购买时间页面 |
| `views/time/orders.vue` | 管理端充值订单列表 |
| `api/time.js` | 计时相关 API 接口 |

### 改造文件

| 文件路径 | 改动 |
|----------|------|
| `views/user/index.vue` | 用户列表增加类型、余额、封禁列 |
| `views/user/edit.vue` | 编辑页增加用户类型选择 |
| `views/user/composables/edit.js` | 默认表单增加 user_type |
| `views/my/info.vue` | 计时用户显示余额卡片 |
| `router/index.js` | 新增路由 |
| `api/user.js` | 新增审核相关 API |
| `utils/i18n` | 新增国际化 key |

---

## 十三、系统配置新增项

在 `system_config` 表或 `application.yml` 中新增：

| 配置键 | 默认值 | 说明 |
|--------|--------|------|
| `time.free_seconds` | 360 | 注册赠送免费秒数 |
| `time.price_per_30min` | 50 | 每30分钟价格（分） |
| `time.buffer_seconds` | 60 | 余额耗尽缓冲秒数 |
| `time.alipay_qrcode_url` | - | 支付宝收款码图片URL |
| `time.deduct_interval` | 30000 | 扣费定时任务间隔(ms) |
| `app.admin-email` | (同 spring.mail.username) | 接收注册通知的管理员邮箱 |
| `app.admin-url` | http://localhost:21114 | 管理后台地址（邮件中的审核链接） |

---

## 十四、开发顺序

```
Phase 1: 基础数据层
  ├── 数据库迁移脚本 (ALTER + CREATE)
  ├── 实体类 (User 改造 + TimeSession + TimeOrder)
  └── Mapper 层

Phase 2: 后端核心逻辑
  ├── UserService 改造 (注册流程 + 登录检查)
  ├── TimeService (扣费 + 充值 + 订单)
  ├── 定时任务 (TimeDeductScheduler)
  └── check-remote / audit/conn 改造

Phase 3: 后端接口
  ├── 注册审核接口
  ├── 计时管理接口 (管理端)
  └── 计时中心接口 (用户端)

Phase 4: 前端页面
  ├── 用户管理改造
  ├── 注册审核页面
  ├── 计时购买页面
  ├── 充值订单管理
  ├── 个人中心改造
  └── 注册页提示改造

Phase 5: 联调测试
  ├── 注册 → 审核 → 登录流程
  ├── 远控 → 计时 → 扣费流程
  ├── 购买 → 支付 → 确认 → 充值流程
  └── 封禁 / 缓冲期 / 边界测试
```

---

**请确认此方案，确认后开始按 Phase 顺序实施。**
