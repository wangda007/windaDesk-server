# RustDesk Server Program
-- 普通用户版本的-hbbr/hbbs--服务版本



## How to build manually

```bash
cargo build --release
```


## 已完成的修改
    1.新增了用户登录后才可以进行远程连接；
    2.增加了对账号的是否可连接功能管理；
    3.添加了设备禁用功能
    4.增加了websocekt 功能


## lisence-Pro 说明

hbbs/hbbr 和客户端代码不需要改动，和超级管理员版本完全一样。

hbbs/hbbr	只做 License 校验（读缓存 + 公钥验签 + 检查租约），不区分后台类型
客户端	不涉及 License 逻辑
hbbs/hbbr 配置 (两个版本相同)
bash

工作流程
┌─────────────────┐     激活/续租      ┌─────────────────┐
│   客户后台       │ ◄──────────────► │   授权中心       │
│   (Java)        │                   │   (超级管理员)   │
└────────┬────────┘                   └─────────────────┘
│
│ 写入 ./data/license.cache
▼
┌─────────────────┐
│   hbbs / hbbr   │  读取缓存 + 公钥验签
│   (Rust)        │
└─────────────────┘
唯一区别在 Java 后台：
超级管理员版：有私钥，可生成/管理 License
客户版：仅有公钥，只能激活/查看状态

### 配置要求说明
各组件配置需求
组件	JWT_KEY	License 密钥	邮箱	数据库/Redis
Java API	✅ 需要	✅ 需要	✅ 需要	✅ 需要
hbbs	    ✅ 需要	    ❌	    ❌	❌
hbbr	        ❌	    ❌	    ❌	❌
RustDesk 客户端	❌	    ❌	    ❌	❌



