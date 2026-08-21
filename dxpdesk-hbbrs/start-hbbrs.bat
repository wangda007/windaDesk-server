@echo off
setlocal
cd /d "%~dp0"

rem ============================================================
rem  dxpdesk 服务端一键启动脚本（先 hbbr 中继，再 hbbs 注册）
rem
rem  使用前只需改下面 4 个变量：
rem    KEY      通信密钥。首次部署保持 _ 即可（自动生成密钥对，
rem             生成后把同目录 id_ed25519.pub 里的字符串填到客户端
rem             的 Key 输入框）。已有密钥则填自己的 key。
rem    RELAY_IP 中继服务器地址：hbbr 与 hbbs 同机就用 127.0.0.1，
rem             分开部署时填运行 hbbr 那台机器的公网/内网 IP。
rem    DB_PASS  MySQL 中 dxpdesk 账号的密码（init_mysql.sql 里设的那个）
rem    DB_HOST  MySQL 地址，同机为 127.0.0.1
rem  注意：hbbr 不需要数据库；hbbs 必须配置 DB_URL，否则启动即报错退出。
rem ============================================================

set "KEY=_"
set "RELAY_IP=127.0.0.1"
set "DB_PASS=YourStrongPassword"
set "DB_HOST=127.0.0.1"
set "DB_PORT=3306"
set "DB_NAME=dxpdesk"
set "DB_USER=dxpdesk"

set "DB_URL=mysql://%DB_USER%:%DB_PASS%@%DB_HOST%:%DB_PORT%/%DB_NAME%"
set "MAX_DATABASE_CONNECTIONS=20"

if not exist "hbbr.exe" (
  echo [错误] 当前目录找不到 hbbr.exe
  pause
  exit /b 1
)
if not exist "hbbs.exe" (
  echo [错误] 当前目录找不到 hbbs.exe
  pause
  exit /b 1
)

echo [1/2] 启动中继服务 hbbr ...
start "dxpdesk-hbbr" cmd /k hbbr.exe -k %KEY%

echo      等待 hbbr 就绪（5 秒）...
timeout /t 5 /nobreak >nul

echo [2/2] 启动注册服务 hbbs ...
start "dxpdesk-hbbs" cmd /k hbbs.exe -r %RELAY_IP%:53442 -k %KEY%

echo.
echo 已在两个新窗口分别启动 hbbr 和 hbbs。
echo 客户端需要填写的 Key 在同目录 id_ed25519.pub 文件里。
echo 关闭服务：直接关掉那两个窗口即可。
pause
endlocal
