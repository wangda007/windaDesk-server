# RustDesk Server Program

[![build](https://github.com/rustdesk/rustdesk-server/actions/workflows/build.yaml/badge.svg)](https://github.com/rustdesk/rustdesk-server/actions/workflows/build.yaml)

[**Download**](https://github.com/rustdesk/rustdesk-server/releases)

[**Manual**](https://rustdesk.com/docs/en/self-host/)

[**FAQ**](https://github.com/rustdesk/rustdesk/wiki/FAQ)

[**How to migrate OSS to Pro**](https://rustdesk.com/docs/en/self-host/rustdesk-server-pro/installscript/#convert-from-open-source)

Self-host your own RustDesk server, it is free and open source.

## How to build manually

```bash
cargo build --release
```

Three executables will be generated in target/release.

- hbbs - RustDesk ID/Rendezvous server
- hbbr - RustDesk relay server
- rustdesk-utils - RustDesk CLI utilities

You can find updated binaries on the [Releases](https://github.com/rustdesk/rustdesk-server/releases) page.

If you want extra features, [RustDesk Server Pro](https://rustdesk.com/pricing.html) might suit you better.

If you want to develop your own server, [rustdesk-server-demo](https://github.com/rustdesk/rustdesk-server-demo) might be a better and simpler start for you than this repo.

## Database (MySQL 5.7+)

hbbs stores registered devices in MySQL (hbbr does not use a database).
`DB_URL` is required; hbbs refuses to start without it.

One-time MySQL setup (run as root):

```sql
CREATE DATABASE dxpdesk DEFAULT CHARACTER SET utf8mb4;
CREATE USER 'dxpdesk'@'%' IDENTIFIED BY 'YourStrongPassword';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX ON dxpdesk.* TO 'dxpdesk'@'%';
FLUSH PRIVILEGES;
```

The `peer` table is created automatically on first start; after that the
account can be narrowed to SELECT/INSERT/UPDATE/DELETE.

Start hbbs with the connection url (password is never logged):

Windows (start_hbbs.bat next to hbbs.exe):

```bat
@echo off
set DB_URL=mysql://dxpdesk:YourStrongPassword@127.0.0.1:3306/dxpdesk
set MAX_DATABASE_CONNECTIONS=20
hbbs.exe -r <relay-server-ip>:53442 -k <your-key>
```

Linux:

```bash
export DB_URL='mysql://dxpdesk:YourStrongPassword@127.0.0.1:3306/dxpdesk'
./hbbs -r <relay-server-ip>:53442 -k <your-key>
```

Connection-pool keep-alive is built in: connections are tested before each
use, recycled every 30 minutes, and pinged every 5 minutes, all well below
MySQL's default 8-hour `wait_timeout`, so idle connections are not left to
die in the pool ("server has gone away"). No MySQL server tuning is needed.
TLS is disabled by default (MySQL 5.7's bundled yaSSL is incompatible with
modern TLS clients); append `?ssl-mode=required` to `DB_URL` to force TLS.

## Installation

Please follow this [doc](https://rustdesk.com/docs/en/self-host/rustdesk-server-oss/)


