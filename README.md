# tty-bridge

通用堡垒机多会话 SSH / SFTP 桥接工具：纯 Go 原生实现，不绑定特定堡垒机客户端或虚拟化软件。

## 产物
- `tty-bridge`（macOS / Linux / Windows）：Hub 服务端 + 通用 CLI 客户端
- `tty-bridge-shim.exe`（Windows `-H=windowsgui`）：无黑框极薄接入入口，供任意堡垒机客户端配置为 PuTTY / WinSCP 路径

## 构建与测试
```bash
make all          # 运行单测并编译 macOS arm64 + Windows arm64
make install      # 安装 tty-bridge 与短命令 ttyb 到 ~/.local/bin
make build-win-amd64
```

## Windows 端部署
1. 将 `tty-bridge.exe` 与 `tty-bridge-shim.exe` 放到同一目录（如 `C:\Users\<you>\tty-bridge\`）。
2. 在堡垒机客户端把 PuTTY / WinSCP 路径指向 `tty-bridge-shim.exe`。
3. 注册登录自启计划任务并启动 Hub（绝不监听 `0.0.0.0` 或 VPN 网卡）：
   ```powershell
   # 示例：除本机 127.0.0.1 外，仅额外绑定私有虚拟网段
   schtasks /Create /TN TTYBridgeHub /SC ONLOGON /RL LIMITED /F /TR "`"C:\Users\<you>\tty-bridge\tty-bridge.exe`" hub --listen 10.211.55.0/24:17654"
   schtasks /Run /TN TTYBridgeHub
   ```
   - 首次启动会在 `%USERPROFILE%\.tty-bridge\config.json` 自动生成 `hub.token`，供客户端首次 `ttyb login` 配对。
   - 跨虚拟机访问时，仅对宿主机 IP 放行一条入站防火墙规则（如 `New-NetFirewallRule -DisplayName "tty-bridge" -Direction Inbound -Protocol TCP -LocalPort 17654 -RemoteAddress 10.211.55.2 -Action Allow`）。
   - 若跨公司内网连独立物理机，建议去掉 `--listen`（仅监听 `127.0.0.1`），通过 SSH 隧道或 WireGuard 访问。

## 客户端日常使用
```bash
# 首次登录一次（交互无回显粘贴 Hub Token，自动写入 ~/.tty-bridge/config.json）
ttyb login http://10.211.55.3:17654

# 打开离线只读/可接管 Web 终端控制台（一次性 Ticket 自动换 HttpOnly Cookie）
ttyb web

# 多会话管理与操作
ttyb ls
ttyb exec ssh-1 "docker ps"
ttyb read ssh-1 --offset 0 --strip-ansi        # 从起始位置读取
ttyb read ssh-1 --wait-quiet 500 --strip-ansi  # 仅等待新输出静默 500ms 后返回
ttyb send ssh-1 --ctrl-c
ttyb watch ssh-1                               # 只读实时跟随
ttyb watch -i ssh-1                            # 交互输入（Ctrl+] 脱离，不断开远端）
ttyb close ssh-1                               # 关闭并移除会话

# SFTP 长连接流式传输
ttyb sftp-ls sftp-1 /root
ttyb put sftp-1 ./image.tar /root/image.tar
ttyb get sftp-1 /var/log/app.log ./app.log

# 临时切回原版 PuTTY / WinSCP GUI
ttyb mode passthrough
ttyb mode bridge
```
