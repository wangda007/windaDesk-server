-- ============================================================
-- dxpdesk 服务端 MySQL 初始化脚本（用 root 执行一次）
--   mysql -uroot -p < init_mysql.sql
-- 执行前请把下面的 YourStrongPassword 改成你自己的强密码，
-- 并把同一个密码填到 start_hbbs.bat 的 DB_URL 里。
-- peer 表由 hbbs 首次启动时自动创建，无需手工建表。
-- ============================================================

CREATE DATABASE IF NOT EXISTS dxpdesk DEFAULT CHARACTER SET utf8mb4;

CREATE USER IF NOT EXISTS 'dxpdesk'@'%' IDENTIFIED BY 'YourStrongPassword';

-- CREATE/ALTER/INDEX 仅供 hbbs 首次启动自动建表使用，
-- 建表成功后可执行下方“权限收窄”语句。
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX
ON dxpdesk.* TO 'dxpdesk'@'%';

FLUSH PRIVILEGES;

-- ------------------------------------------------------------
-- 可选：hbbs 首次启动、peer 表创建成功后，收窄权限（更安全）：
--
-- REVOKE CREATE, ALTER, INDEX ON dxpdesk.* FROM 'dxpdesk'@'%';
-- FLUSH PRIVILEGES;
-- ------------------------------------------------------------
