# tty-bridge

通用堡垒机多会话终端与文件桥接工具：纯 Go 原生实现，平等支持原生 SSH / SFTP 与网页 Guacamole HTML5，单 Hub 统一管理多客户环境

## 产物
- `tty-bridge`（短命令 `ttyb`，macOS）：全局 Hub 服务端 + CLI 客户端 + 离线 Web 控制台
- `tty-bridge-shim.exe`（Windows，`-H=windowsgui` 无黑框）：桌面客户端接入入口（PuTTY / WinSCP），内置 `--proxy` 极薄 HTTP CONNECT 转发供远程 Hub 穿越虚拟机 VPN
- `ext/`：极简 Chrome MV3 扩展，拦截网页 Guacamole HTML5 登录并自动接入本机 Hub

## 构建与测试
```bash
make all              # 运行单测并编译 macOS Hub + Windows arm64 shim
make install          # 安装 tty-bridge 与 ttyb 到 ~/.local/bin
make build-win-amd64  # 编译 Windows amd64 shim
```

## macOS 主 Hub 部署
```bash
make install
# 仅本机使用时无需额外配置；如需接 Win 虚拟机，在 ~/.tty-bridge/config.json 配置 hub.listen（如 ["10.211.55.0/24:17654"]，支持动态网卡挂载）
ttyb service install   # 注册 launchd 开机常驻，日志写入 ~/.tty-bridge/hub.log
ttyb token             # 查看本机 Hub Token（供 Chrome 扩展与远程 shim 配对）
```
- 本机 `ttyb` 默认直连 `127.0.0.1:17654` 并自动读取本机 Token
- Chrome 扩展：在 `chrome://extensions` 开启开发者模式，加载仓库下的 `ext/` 目录，弹窗填入 `ttyb token` 即可

## Windows 端部署（仅需穿 Win VPN 接入桌面堡垒机客户端时）
只需部署单个 `tty-bridge-shim.exe`：
1. 将 `tty-bridge-shim.exe` 放到固定目录（如 `C:\Users\<you>\tty-bridge\tty-bridge-shim.exe`），并在堡垒机客户端把 PuTTY / WinSCP 路径指向它。
2. 编辑 `%USERPROFILE%\.tty-bridge\config.json`（连向远端 Hub 时会自动拉起本机 `:17655` 代理）：
   ```json
   {
     "client": {
       "server_url": "http://10.211.55.2:17654",
       "token": "<macOS ttyb token>"
     }
   }
   ```
3. 放行宿主机到代理端口的入站规则（如已关闭 Windows 防火墙可跳过）：
   ```powershell
   New-NetFirewallRule -DisplayName "tty-bridge-proxy" -Direction Inbound -Protocol TCP -LocalPort 17655 -RemoteAddress 10.211.55.2 -Action Allow
   ```

## 日常使用
```bash
ttyb ls
ttyb web                                      # 打开离线 Web 控制台（支持双能力终端/文件切换）
ttyb exec ssh-1 "docker ps"                   # 原生 SSH 与 Guacamole 均使用同一套命令
ttyb read guac-1 --wait-quiet 500 --strip-ansi
ttyb send guac-1 --ctrl-c
ttyb watch -i guac-1                          # 交互输入（Ctrl+] 脱离，不断开远端）
ttyb sftp-ls guac-1 /root                     # SFTP 与 Guacamole 均支持文件浏览与传输
ttyb put guac-1 ./app.tar /tmp/app.tar
ttyb get guac-1 /etc/hostname ./hostname
ttyb mode passthrough                         # 全局切换透传（同步生效于 shim 与 Chrome 扩展）
ttyb mode bridge
ttyb close guac-1                             # 支持 ttyb close -a 关闭全部会话
```
