# 屏幕墙（Screen Wall）功能文档

> 版本：v1.0  
> 最后更新：2026-04-02

---

## 目录

1. [功能概述](#1-功能概述)
2. [整体架构](#2-整体架构)
3. [模块说明](#3-模块说明)
   - [Java 后端](#31-java-后端)
   - [Flutter 被控端](#32-flutter-被控端rust-ffi--dart-服务)
   - [Flutter 主控端](#33-flutter-主控端查看器)
   - [WebClient](#34-webclient-vue3)
4. [数据流](#4-数据流)
5. [关键配置参数](#5-关键配置参数)
6. [API 接口](#6-api-接口)
7. [使用方式](#7-使用方式)
8. [安全与鉴权](#8-安全与鉴权)
9. [部署依赖](#9-部署依赖)
10. [已知限制与扩展方向](#10-已知限制与扩展方向)

---

## 1. 功能概述

**屏幕墙**是一种"轻量预览 + 按需远控"的混合模式功能：

- **预览阶段**：被控端设备每隔固定时间（默认 5 秒）将压缩后的屏幕截图上传至后端，查看端通过 WebSocket 实时接收并以网格方式展示所有在线设备的截图。
- **控制阶段**：查看端点击任意设备卡片，即可通过标准 RustDesk 远控通道（hbbs/hbbr）发起完整远程控制会话。

### 适用场景

- 运维人员统一监控同账号下多台服务器/工作站
- 管理人员快速巡检多台设备状态，发现异常后一键介入

---

## 2. 整体架构

```
┌─────────────────────┐          HTTP POST /api/snapshot/upload
│  Flutter 被控端      │ ──────────────────────────────────────────►┐
│  (Controlled)        │   { deviceId, img(base64 JPEG), w, h }     │
└─────────────────────┘                                             │
                                                                    ▼
                                                       ┌────────────────────────┐
                                                       │    Java 后端            │
                                                       │  ScreenSnapshotService  │
                                                       │  Redis: snapshot:{id}   │
                                                       │  TTL = 60s              │
                                                       └────────────┬───────────┘
                                                                    │ WebSocket 推送
                                                                    │ /ws/screen-wall
                                                       ┌────────────▼───────────┐
                                              ┌────────┤    查看端（订阅者）      ├────────┐
                                              │        └────────────────────────┘        │
                                              ▼                                           ▼
                                 ┌─────────────────────┐                    ┌──────────────────────┐
                                 │  Flutter 主控端       │                    │  WebClient (Vue3)    │
                                 │  ScreenWallPage      │                    │  /my/screenwall      │
                                 │  点击 → newRemote    │                    │  点击 → 远控页面      │
                                 └─────────────────────┘                    └──────────────────────┘
```

---

## 3. 模块说明

### 3.1 Java 后端

| 文件 | 职责 |
|------|------|
| `controller/api/ScreenSnapshotController.java` | REST 接口：上传截图、查询快照列表 |
| `service/ScreenSnapshotService.java` | 截图存储（Redis）、WebSocket 会话管理、实时推送 |
| `ws/ScreenWallWebSocketHandler.java` | WebSocket 处理器：鉴权、注册查看会话、发送初始快照 |
| `config/ScreenWallWsConfig.java` | 注册 WebSocket 端点 `/ws/screen-wall` |

**Redis 存储结构：**

```
Key:   snapshot:{deviceId}
Value: JSON { deviceId, userId, img, w, h, ts }
TTL:   60 秒（超过 60s 未更新自动过期，设备视为离线）
```

---

### 3.2 Flutter 被控端（Rust FFI + Dart 服务）

**Rust FFI 函数**（`src/flutter_ffi.rs`）：

```rust
pub fn main_take_screenshot(quality: u8, max_width: u32) -> Vec<u8>
```

- 使用 `scrap` crate 捕获主显示器画面
- 支持 BGRA / RGBA 两种像素格式（自动识别）
- 最近邻缩放到目标宽度（保持宽高比）
- 使用 `jpeg-encoder` 压缩为 JPEG 字节
- 桌面平台（Windows/macOS/Linux）有效，移动端返回空

**Dart 上传服务**（`lib/services/screen_capture_upload_service.dart`）：

```
ScreenCaptureUploadService（单例）
├── start()         启动定时器（每 5 秒触发一次）
├── stop()          停止定时器
├── restart()       重启
└── syncWithSetting() 读取本地选项 "screen-wall-enabled" 自动启停
```

上传流程（每次 tick）：

```
读取 access_token（空则跳过）
    ↓
调用 bind.mainTakeScreenshot(quality:60, maxWidth:854)
    ↓
base64 编码
    ↓
POST {apiServer}/api/snapshot/upload
     { deviceId, img, w, h }
     Authorization: Bearer {token}
```

**UI 开关**（`lib/desktop/pages/desktop_home_page.dart`）：

- 首页左侧面板新增 **"Screen Wall Preview"** Toggle Switch
- 本地选项键：`screen-wall-enabled`（值为 `Y` / 空）
- 应用退出时自动调用 `service.stop()`

---

### 3.3 Flutter 主控端（查看器）

**文件**：`lib/desktop/pages/screen_wall_page.dart`

**核心功能：**

- 连接 `ws://{apiServer}/ws/screen-wall?token={JWT}`
- 接收服务端推送的 JSON 消息，维护 `Map<deviceId, DeviceSnap>`
- GridView 展示设备截图，支持 2/3/4/6 列切换
- WebSocket 断线自动重连（5 秒后重试）
- Hover 效果 + 点击调用 `rustDeskWinManager.newRemoteDesktop(deviceId)`

**入口**：`lib/desktop/pages/connection_page.dart`

- ID 输入框下方新增 **"Screen Wall"** 按钮
- 点击弹出 1100×700 Dialog 嵌入 `ScreenWallPage`

---

### 3.4 WebClient (Vue3)

**文件**：`rustdesk-api-web/src/views/screenwall/index.vue`

**路由**：`/my/screenwall`（在 `src/router/index.js` 的 `/my` 区段注册）

**功能与 Flutter 主控端对等：**

- 连接 WebSocket，实时更新设备截图网格
- 支持列数切换、连接状态指示、手动刷新
- 点击设备卡片跳转至 WebClient 远控页面

---

## 4. 数据流

### 上传流（被控端 → 后端）

```
1. 被控端（每 5s）   →  POST /api/snapshot/upload
                          Header: Authorization: Bearer {JWT}
                          Body:   { deviceId, img(JPEG base64), w, h }

2. 后端验证 JWT       →  解析 userId，验证 deviceId 归属

3. 存储 Redis         →  SET snapshot:{deviceId}
                          Value: { deviceId, userId, img, w, h, ts }
                          EX 60

4. 广播推送           →  向该 userId 的所有在线查看端 WebSocket 会话推送相同 JSON
```

### 订阅流（查看端 → 后端 → 查看端）

```
1. 查看端连接         →  WS /ws/screen-wall?token={JWT}

2. 后端鉴权           →  验证 JWT，获取 userId

3. 注册会话           →  ScreenSnapshotService.registerViewer(userId, session)

4. 发送初始快照       →  从 Redis 查询该 userId 名下所有 snapshot:{*}，批量推送

5. 实时推送           →  每次有被控端上传新截图，立即推送至该 userId 的所有查看会话

6. 断开清理           →  ScreenSnapshotService.removeViewer(userId, session)
```

### WebSocket 消息格式

```json
{
  "deviceId": "123456789",
  "img": "<base64 JPEG>",
  "w": 854,
  "h": 480,
  "ts": 1743580800000
}
```

---

## 5. 关键配置参数

| 参数 | 默认值 | 说明 | 位置 |
|------|--------|------|------|
| 截图间隔 | 3 秒 | 被控端上传频率 | `ScreenCaptureUploadService.intervalSeconds` |
| JPEG 质量 | 60 | 压缩质量（0-100） | `ScreenCaptureUploadService.jpegQuality` |
| 最大宽度 | 854px | 缩放目标宽度（16:9 → 480p） | `ScreenCaptureUploadService.maxWidth` |
| Redis TTL | 30 秒 | 快照过期时间，超时视设备离线 | `ScreenSnapshotService` |
| 本地选项键 | `screen-wall-enabled` | 被控端开关持久化键名 | `ScreenCaptureUploadService.kOptionKey` |
| WebSocket 路径 | `/ws/screen-wall` | 查看端连接地址 | `ScreenWallWsConfig` |
| 上传接口 | `/api/snapshot/upload` | 被控端上传地址 | `ScreenSnapshotController` |

---

## 6. API 接口

### 6.1 上传截图

```
POST /api/snapshot/upload
Authorization: Bearer {JWT}
Content-Type: application/json

{
  "deviceId": "123456789",
  "img": "<base64 JPEG string>",
  "w": 854,
  "h": 480
}

Response 200: { "code": 0, "msg": "ok" }
Response 401: 未登录或 token 过期
Response 403: deviceId 不属于当前用户
```

### 6.2 WebSocket 连接

```
WS /ws/screen-wall?token={JWT}

连接成功后服务端立即推送所有当前在线设备快照（JSON 数组中逐条发送）
之后每次有新截图上传实时推送单条 JSON
```

---

## 7. 使用方式

### 被控端操作

1. 安装被控端分支构建的 Flutter 客户端
2. 在客户端 **设置 → 账号** 中登录账号
3. 确保 **API Server** 地址已正确填写
4. 首页左侧面板找到 **"Screen Wall Preview"** 开关并打开
5. 开关打开后后台自动每 5 秒截图上传，关闭即停止

### 主控端操作（Flutter 客户端）

1. 安装主控端分支构建的 Flutter 客户端
2. 使用**与被控端相同的账号**登录
3. 主窗口右侧 ID 输入框下方点击 **"Screen Wall"** 按钮
4. 弹出屏幕墙窗口，可看到所有已开启预览的设备实时截图
5. 点击任意设备卡片，自动发起完整远程控制连接

### 主控端操作（WebClient）

1. 打开 WebClient，使用**与被控端相同的账号**登录
2. 侧边栏点击 **"屏幕墙"** 菜单（路由：`/my/screenwall`）
3. 查看设备截图网格，点击设备卡片跳转远控页面

---

## 8. 安全与鉴权

| 环节 | 鉴权方式 | 说明 |
|------|----------|------|
| 截图上传 | HTTP Bearer JWT | 后端验证 token，解析 userId |
| 设备归属校验 | 后端查 Peer 表 | deviceId 必须属于 JWT 对应的 userId |
| WebSocket 连接 | URL 参数 `?token=` | 握手时验证，失败则关闭连接 |
| 数据隔离 | userId 作用域 | 查看端只收到自己账号下设备的截图 |

> **当前不支持跨账号查看**。如需管理员查看所有设备，需在后端扩展角色权限逻辑。

---

## 9. 部署依赖

| 组件 | 要求 | 说明 |
|------|------|------|
| Java 后端 | Spring Boot + WebSocket | `ScreenWallWsConfig` 启用 WebSocket |
| Redis | 任意版本 | 存储截图快照，TTL 自动清理 |
| Flutter 被控端 | 被控端分支构建 | 含 `jpeg-encoder` Rust 依赖 |
| Flutter 主控端 | 主控端分支构建 | 含 `ScreenWallPage` |
| WebClient | Vue3 构建 | 路由 `/my/screenwall` 已注册 |
| 网络 | 被控端可访问 API Server | HTTP + WebSocket 均需畅通 |

### 被控端 Cargo 依赖

```toml
# Cargo.toml
jpeg-encoder = "0.6"
# scrap 已有，无需重复添加
```

---

## 10. 已知限制与扩展方向

| 限制 | 说明 | 可能的扩展方案 |
|------|------|----------------|
| 仅支持同账号 | 查看端只能看自己的设备 | 扩展角色权限，管理员可查看所有设备 |
| GPU Texture 帧不支持 | DXGI GPU 加速场景下截图可能返回空 | 降级到软件渲染路径 |
| 移动端不支持截图上传 | Rust FFI 移动端返回空 | 使用 Flutter 原生截图 API |
| 固定 5 秒间隔 | 不可在 UI 动态调整 | 在设置中增加频率选项 |
| 截图为主显示器 | 多显示器只截取第一个 | 轮询所有显示器分别上传 |
| 无压缩自适应 | 固定 JPEG Q60 / 854px | 根据网络状况动态调整质量 |
