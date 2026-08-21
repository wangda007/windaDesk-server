# dxpdesk 服务端 MySQL 版 · 交付与部署说明（dev-user24）

## 一、交付给用户什么

在你的开发机（dev-user24 分支）执行：

```bash
cargo build --release
```

Windows 上编译产物在 `target\release\`，打一个 zip 交付即可：

```text
dxpdesk-server\
├── hbbs.exe          # ID/注册服务器（需要 MySQL）
├── hbbr.exe          # 中继服务器（不需要数据库、不需要 DB_URL）
├── start_hbbs.bat    # 见下文
├── start_hbbr.bat    # 内容一行：hbbr.exe -k <你的key>
└── init_mysql.sql    # 见下文，用户在 MySQL 里执行一次
```

用户使用步骤（共 4 步）：

1. 安装 MySQL 5.7（或更高）；
2. 用 root 执行一次 `init_mysql.sql`（建库、建账号）；
3. 编辑 `start_hbbs.bat` 里的密码/IP；
4. 先双击 `start_hbbr.bat`，再双击 `start_hbbs.bat`。

`peer` 表由 hbbs 首次启动自动创建，用户不需要手工建表。
旧的 `db_v2.sqlite3` 直接弃用，设备重新注册即可。

### init_mysql.sql

```sql
CREATE DATABASE dxpdesk DEFAULT CHARACTER SET utf8mb4;
CREATE USER 'dxpdesk'@'%' IDENTIFIED BY 'YourStrongPassword';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX
ON dxpdesk.* TO 'dxpdesk'@'%';
FLUSH PRIVILEGES;
```

（CREATE/ALTER/INDEX 只在首次启动自动建表时用到，建表成功后可收窄为
SELECT/INSERT/UPDATE/DELETE。）

### start_hbbs.bat

```bat
@echo off
set DB_URL=mysql://dxpdesk:YourStrongPassword@127.0.0.1:3306/dxpdesk
set MAX_DATABASE_CONNECTIONS=20
hbbs.exe -r <中继服务器IP>:53442 -k <你的key>
```

## 二、DB_URL 怎么填

格式固定为：

```text
mysql://账号:密码@数据库IP:端口/库名
```

逐项对应：

| 位置 | 填什么 | 说明 |
|---|---|---|
| 账号 | `dxpdesk` | init_mysql.sql 里创建的账号 |
| 密码 | 用户自己设的 | init_mysql.sql 里 `IDENTIFIED BY` 那个密码 |
| 数据库IP | `127.0.0.1` 或 MySQL 服务器 IP | MySQL 和 hbbs 同一台机就填 127.0.0.1 |
| 端口 | `3306` | MySQL 默认端口，改过就填实际的 |
| 库名 | `dxpdesk` | init_mysql.sql 里建的库 |

示例：`mysql://dxpdesk:Abc12345@192.168.1.10:3306/dxpdesk`

注意：
- **DB_URL 是必填的**：没配的话 hbbs 启动直接报
  `DB_URL is not set...` 并退出，不会再悄悄落回 sqlite 文件；
- **hbbr 不需要 DB_URL**，中继不碰数据库；
- 日志里密码自动打码显示为 `mysql://dxpdesk:****@...`；
- 默认不走 TLS（MySQL 5.7 自带的旧 TLS 不兼容），内网直连即可；
  如需强制 TLS 在 URL 末尾加 `?ssl-mode=required`。

## 三、给用户的通俗解释

### 之前为什么几十台就"挂"？

旧版设备信息存在一个 **SQLite 单文件**里，而且服务端只开了 **1 条**数据库
连接：所有设备的注册/上线写入都要排队过这一条连接，SQLite 写文件时还要
锁整个文件。几十台设备频繁重连测试时，写入互相排队、文件被锁住，后面的
请求全部超时，看起来就是"数据库挂了"。这是 SQLite 单文件锁的机制问题，
不是设备数量太多。

### 这次换 MySQL 后为什么能扛住万级设备？

1. **MySQL 是独立的数据库服务**（InnoDB 行级锁），不再是"一个文件一把锁"，
   多条写入可以并行；
2. **连接池默认 20 条连接**并发处理，不再是 1 条连接排队；
3. **设备心跳/在线状态在 hbbs 内存里维护，根本不写数据库**——数据库只在
   设备首次注册、换密钥、管理查询时才动，1 万台设备稳定在线时数据库
   几乎是空闲的；
4. 设备查询走 `id` 唯一索引，单次查询毫秒级，1 万行对 MySQL 是很小的表；
5. 数据库如果临时不可用，hbbs 进程不会崩，已在线设备的连接和中继转发
   照常工作，恢复后自动重连。

### "8 小时被踢"是怎么回事，怎么解决的？

MySQL 默认参数 `wait_timeout=28800`（8 小时）：一条连接闲置满 8 小时会被
MySQL 服务器单方面掐掉。旧式写法连接一直留在池里，半夜没人用，早上第一
个请求拿到的是"死连接"，报 "MySQL server has gone away"。

这次在程序里根治了（用户什么都不用配）：
- 每次从连接池取连接前先 **ping 检活**，死连接自动丢弃重建；
- 连接闲置 10 分钟自动回收、最长 30 分钟强制换新；
- 后台每 5 分钟发一次 `SELECT 1` 保活兜底。

三层机制都远小于 8 小时，所以池子里不会再留下过期的死连接。

## 四、本次改动与验证

改动文件（已写回本机 dev-user24，SHA-256 校验一致）：
`Cargo.toml`、`Cargo.lock`、`src/database.rs`（重写）、`src/peer.rs`、
`.env`、`README.md`。hbbr/网络/中继逻辑零改动。

云端已在真实 MySQL 5.7 上验证：
- `cargo build --release` 通过（hbbs/hbbr/rustdesk-utils）；
- 集成测试通过：自动建表、并发 1 万台设备注册+读取、同 uuid 复活软删除
  设备、不同 uuid 防顶号、pk 更新、软删除/恢复、created_at 读取；
- 实跑 hbbs：未配 DB_URL 清晰报错退出；配好后自动建表、正常监听。

Windows exe 需在你的 Windows 机器上 `cargo build --release` 产出
（云端是 Linux，交叉编译 MSVC 目标不可行）。
