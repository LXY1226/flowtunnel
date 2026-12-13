# FlowTunnel

[![CI and Release](https://github.com/LXY1226/flowtunnel/actions/workflows/ci.yml/badge.svg)](https://github.com/LXY1226/flowtunnel/actions/workflows/ci.yml)

FlowTunnel 将 Windows 服务端本机的 TCP 和 UDP 服务提供给 Windows、Linux 和 Android 客户端。透明模式使用虚拟 IPv4 地址，默认 `10.200.0.1`，每个 UDP 五元组使用独立 Fake TCP 会话。免特权模式通过本机端口映射提供 TCP 和 UDP over TCP。两种模式共用一个服务端 TCP 监听端口。

## Ping 与免特权端口转发

先更新服务端，在客户端使用现有客户端 TOML。Windows 使用 `bin\flowtunnel.exe`，Linux 使用 `bin/linux/flowtunnel`，Android 也可直接使用应用。

```sh
flowtunnel ping client.toml
flowtunnel forward client.toml 18080 8080
```

`ping` 可独立运行。完成认证和密钥协商后，客户端发送携带随机数的加密数据报并校验回显。成功输出一行 JSON，失败以非零状态退出。握手和回显各有 5 秒期限。

- `rtt_ms` 是单次应用层往返耗时，单位毫秒，不含 DNS、连接和握手。
- `mtu` 是已连接 IPv4 TCP socket 的内核 `IP_MTU`，单位字节，查询失败为 `null`。该值只反映本机内核已知的路径，可能受回环、代理或 VPN 影响，不能用作 UDP 报文上限。
- `transport` 描述探测使用的传输。目前为 `udp-over-tcp`，探测走独立连接，不检查目标应用、透明模式的 Fake TCP 路径或特定业务流。

`forward` 同时监听 `127.0.0.1:18080` 的 TCP 和 UDP，分别转到服务端 `127.0.0.1:8080` 上的相应协议。示例端口可替换。无需虚拟网卡或修改路由，应用需能指定访问地址。**本机其他应用也能访问监听端口**，请只映射可信服务。按 Ctrl+C 结束。

免特权模式是显式选择的备用路径，已建立的透明模式会话不会自动切换。监听成功仅说明本地转发已启动，首次业务流量到来时才连接服务端。每条 TCP 连接独立转发，每个本地 UDP 来源使用独立的加密 TCP 连接。保留数据报边界和空包，最大 65507 字节。TCP 重传可能造成队头阻塞。客户端最多接收 128 个并发 TCP 连接和 64 个 UDP 来源，每个来源最多排队 64 包或 512 KiB，超过上限丢弃新包。双向空闲时客户端 120 秒、服务端 150 秒后回收 UDP 转发会话。

FT01 握手的模式字段受认证保护。模式 1 是 TCP 字节流，模式 3 每个加密 Data 记录携带一个 UDP 数据报，沿用严格递增的记录序号。模式 3 的端口 0 仅用于单次 16 字节回显，不打开目标 socket。所有操作都需要通过双向握手确认。

## 客户端连接与流量

Android 开启隧道后，点击隧道名称，再点右上角 **连接**。列表每秒刷新，可按地址、端口或传输方式搜索。顶部显示本次启动以来的累计流量及最近采样间隔的平均速率，搜索只过滤列表。

Windows、Linux 和 Android 的命令行客户端可在启动时加上 `--debug`。调试接口使用进程标准输出，无需监听管理端口。调用方需持续读取输出，并只解析以 `FT_STATS ` 开头的行，后半部分为 JSON。

```sh
flowtunnel run client.toml --debug
flowtunnel forward client.toml 18080 8080 --debug
```

- `elapsed_ms` 是单调时钟计时的运行毫秒数。`up` 和 `down` 是客户端视角的累计业务字节，包括已关闭连接，不含握手、加密帧头和重传开销。计数表示本端完成写入，不能证明对端业务已处理。
- `connections` 只包含当前 TCP 连接和 UDP 会话。每项有本次运行内唯一的 `id`、`source`、`target`、`transport`（`tcp`、`udp-over-tcp` 或 `fake-tcp`）和独立的 `up`、`down`。透明模式显示虚拟目标地址，端口转发显示服务端回环目标。UDP 会话在空闲回收前可显示为零速率。
- 速率按相邻样本的字节差除以时间差计算。两次采样之间即已关闭的短连接只计入总量。快照包含连接地址和端口，请妥善处理重定向的日志。

## Windows 构建

需要 Windows x64、Visual Studio 2026 C++ 工具链、CMake、PowerShell 和 Python 3（仅本地测试需要 Python）。

```powershell
.\scripts\build.ps1
```

构建脚本下载固定版本的 [WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2)，
验证驱动 Authenticode 签名，以 MSVC/CMake 构建 C++20 程序并执行 CTest，然后生成 `bin\flowtunnel.exe`、`WinDivert.dll` 和 `WinDivert64.sys`。
TCP 异步 I/O 使用 Asio 1.36.0，配置解析使用 toml++ 3.4.0，加密使用 Windows CNG。依赖版本固定，源码归档校验 SHA-256。
依赖包和构建输出位于忽略目录，不修改上层 WireGuard 源码。

## Linux 客户端与 LAN 网关

Linux 当前只提供客户端，服务端移植为 TODO。C++20 协议、Asio TCP 转发、分片与 ACK 状态机与 Windows 共用；Linux 密码调用使用 OpenSSL 3，Windows 使用 CNG。
Linux 应用入口使用 TUN 和内核 TCP 反射，Fake TCP 入站使用 libnetfilter_queue，外层原始 IPv4 发送使用 `IP_HDRINCL`。每条 UDP 会话只隔离自己的四元组，不接管外层原生 TCP。

需要 CMake 3.24 或更新版本、C++20 编译器、OpenSSL 3 开发包、libnetfilter_queue、libmnl、iproute2、iptables、curl 和 unzip。例如 Debian/Ubuntu：

```sh
sudo apt-get install build-essential cmake libssl-dev libnetfilter-queue-dev libmnl-dev iproute2 iptables curl unzip
sh scripts/build-linux.sh
```

输出为 `bin/linux/flowtunnel`；Linux 构建目录为 `build/linux`。构建脚本验证固定 Asio/toml++ 源码归档的 SHA-256，不下载 WinDivert。
复制 `client.linux.example.toml`，填写现有 Windows 服务端地址和相同密钥。本机模式删除 `lan_interfaces` 或使用空数组：

```toml
mode = "client"
endpoint = "myserver.example.com:31828"
key = "<与 Windows 服务端相同的密钥>"
virtual_ip = "10.201.0.1"
tun_address = "10.201.0.2"
lan_interfaces = []
```

```sh
bin/linux/flowtunnel check client.toml
sudo bin/linux/flowtunnel run client.toml
```

进程创建独占的 `ft-client`、虚拟地址 `/32` 路由和自身的 Netfilter 链。SIGINT/SIGTERM 关闭队列、TUN 与会话并删除自身规则；不重置全局防火墙或路由。启动需要创建 TUN、管理 Netfilter 和发送原始 IPv4 的权限。
Linux 从实际出口路径查询 MTU，限制发送分片，并跳过超过本地上限的 MTU 探测。
返回 LAN 的 UDP 数据报允许内核按出口 MTU 分片，合成回包使用逐报递增的 IPv4 ID。

作为路由器客户端时，填写允许访问隧道的实际 LAN 接口，例如 `lan_interfaces = ["br-lan"]`，并预先启用 `net.ipv4.ip_forward=1`。虚拟地址和 TUN 地址应避开现有 LAN 地址。
下游设备访问 `10.201.0.1:<服务端目标端口>`，无需安装 FlowTunnel。若设备默认网关就是该路由器，不需另外设置路由；否则应将虚拟地址 `/32` 路由指向运行 FlowTunnel 的路由器。
只允许配置的 LAN 接口与虚拟地址之间转发，其它涉及 `ft-client` 的转发丢弃；空接口列表为本机模式。

### OpenWrt firewall4

目标固件需提供 C++20 runtime、OpenSSL 3、TUN 和 NFQUEUE。当前实现使用 `iptables-nft -j NFQUEUE` 的 xtables compatibility 路径，需要 `iptables-nft` 和 `iptables-mod-nfqueue`，以及 `libnetfilter-queue`、`libmnl`、`libopenssl`、`libstdcpp`、`kmod-tun`；相关 queue/compat 内核模块由包依赖带入。
使用目标架构与固件的 SDK 构建；WSL 的 glibc/x86_64 二进制不能作为任意 OpenWrt 固件的通用程序。

fw4 的 zone policy 需要独立配置：其它 nftables base chain 的 DROP 不能被客户端自身的 FORWARD ACCEPT 覆盖。
配置 `lan_interfaces` 后，可使用专用脚本安装 `ftclient` zone 和双向虚拟地址规则：

```sh
sh scripts/openwrt-firewall.sh install /etc/flowtunnel/client.toml lan /usr/bin/flowtunnel
# 删除本脚本管理的规则：
sh scripts/openwrt-firewall.sh remove /etc/flowtunnel/client.toml lan /usr/bin/flowtunnel
```

运行该脚本时不要同时在 LuCI/UCI 编辑 firewall。脚本使用独立 staging、检查配置变动并仅管理自己的三个 section；检测到其它变动会返回失败。它不会恢复整份旧防火墙配置。OpenWrt SDK 构建与真实 fw4 设备行为需针对目标固件验证。

## Android 客户端

Android 客户端使用独立 C++ 可执行文件，不注册 Android VPN 服务。默认端口转发和 Ping 无需 Root。仅支持本机客户端，`lan_interfaces` 必须为空。
透明模式通过 Root 打开 `/dev/tun`，系统需要 TUN、NFQUEUE、原始 IPv4 socket、`/system/bin/ip` 和带 NFQUEUE target 的 `iptables`。Root domain 的 SELinux 策略也必须允许这些操作。

在 Linux x86_64 或 WSL 中构建，支持 Android 9 / API 28 及更新版本：

```sh
sh scripts/build-android.sh arm64-v8a
sh scripts/build-android.sh x86_64
```

构建脚本固定 NDK r30、OpenSSL 3.5.9 和 Netfilter 依赖的源码校验值，并应用限定于 Android 的 UAPI 头文件补丁。OpenSSL、libmnl、libnfnetlink、libnetfilter_queue 和 C++ runtime 静态链接；输出为 `bin/android/<ABI>/flowtunnel`，只动态依赖 Android 的 libc、libm、libdl。
构建需要 CMake、make、pkg-config、Perl、curl、unzip、tar 和 patch；可通过 `ANDROID_NDK_HOME` 使用相同版本的已有 NDK，通过 `ANDROID_BUILD_DIR` 指定独立构建缓存。

### Android 应用

在 WSL 中生成上述两个 ABI 的客户端后，在 Windows 使用 PowerShell 7.3+、JDK 11（设置 `JAVA_HOME`）、Android SDK Platform 36.1 和 Build Tools 36.1.0 打包。脚本读取 `ANDROID_HOME` 或 `ANDROID_SDK_ROOT`，默认使用用户目录下的 `AppData\Local\Android\Sdk`。

```powershell
pwsh -File scripts/build-apk.ps1
adb install -r bin/flowtunnel-debug.apk
python tests/android_package_test.py
```

调试签名保存在 `build/apk/debug.keystore`，仅用于本地测试。包内同时包含 arm64-v8a 和 x86_64 客户端。测试从已安装的 APK 读取对应架构的程序，检查标准输入配置解析，不需要 Root。

点击 **＋** 添加隧道，填写服务端端点和共享密钥。默认选择免 Root 端口映射，填写本机端口和服务端目标端口。需要虚拟地址时打开 **Root 透明隧道** 并填写地址。允许保存多个配置，应用同时仅运行一个。点名称进入详情页，可复制地址或点击 **Ping**。前台通知支持断开。

配置名称保存在应用私有存储中，其他字段通过 Android Keystore 中的 AES-GCM 密钥加密。前台服务通过标准输入向 `forward -` 或 `run -` 传递以 NUL 结尾的 TOML，随后保持管道打开。断开或应用进程退出导致管道关闭时，客户端请求停止。透明模式依赖 Root 管理器支持 `su -c` 并传递标准输入和 EOF。

### Android 命令行部署

复制 `client.android.example.toml`，填写 Windows 服务端地址和共享密钥，再部署匹配设备 ABI 的程序。例如：

```sh
adb shell mkdir -p /data/local/tmp/flowtunnel-client
adb push bin/android/arm64-v8a/flowtunnel /data/local/tmp/flowtunnel-client/flowtunnel
adb push client.toml /data/local/tmp/flowtunnel-client/client.toml
adb shell su 0 chown 0:0 /data/local/tmp/flowtunnel-client/flowtunnel /data/local/tmp/flowtunnel-client/client.toml
adb shell su 0 chmod 700 /data/local/tmp/flowtunnel-client/flowtunnel
adb shell su 0 chmod 600 /data/local/tmp/flowtunnel-client/client.toml
adb shell su 0 /data/local/tmp/flowtunnel-client/flowtunnel check /data/local/tmp/flowtunnel-client/client.toml
adb shell su 0 /data/local/tmp/flowtunnel-client/flowtunnel run /data/local/tmp/flowtunnel-client/client.toml
```

应用访问配置的 `virtual_ip:<服务端目标端口>`。客户端拥有优先级 9000、仅匹配虚拟地址 `/32` 的规则，以及路由表 51828；启动拒绝已有规则或路由占用这些资源。其它目的地址继续使用 Android 原有路由。
外层 TCP、UDP 路径查询和原始 Fake TCP socket 设置 `protectedFromVpn`，默认选择物理网络。应用回包通过原始 IPv4 在本机 loopback 交付，避免其它 VPN 对入站接口的隔离。SIGINT/SIGTERM 清理自有规则和 TUN；SIGKILL 不执行规则清理。

Fake TCP 需要网络保留原始 TCP 包头、option 和序号，TCP 终止代理不满足这一条件。MuMu 的 proxy-only NAT 无法作为默认物理 Fake TCP 测试链路；`tests/android_vpn_coexist_e2e.py` 使用官方 WireGuard GoBackend 构建保留原始 IP 包的实验链路，并以普通应用 UID 验证两个数据路径及 loopback 回包。该实验不能代替手机物理网络、SELinux enforcing 和厂商内核的验证。
默认功能探针检查单会话 0～60000 字节 UDP，以及四会话 32/512/1100/4096 字节并发；`--stress-large-udp` 另行运行四会话 32000/60000 字节突发压力，原始结果单独保存。UDP 不提供零丢包保证，压力结果中的丢包不得解释为通过。
服务端采用相同源码的新构建才能依据对端 MSS 限制分片和探测；只升级客户端不能改变既有服务端的发送上限。

## CI 与自动发布

每次分支推送、针对 `main` 的 PR 和手动触发都会构建以下产物，最终安装包与 SHA-256 校验文件保留 14 天。

- Windows x64 ZIP。使用 VS 2026，运行原生 CTest、WinDivert 双端、数据报协议和路径轮换测试。
- Linux x86_64 tar.gz。在 Ubuntu 24.04 构建并运行原生 CTest。
- Android 通用调试 APK。分别编译 arm64-v8a、x86_64 客户端，合并打包并验证签名，在 Android 15 x86_64 模拟器安装、启动并测试配置管道。CI 每次生成临时调试签名，跨构建安装时可能需要卸载旧应用，会清除本机配置。

发布新版本时推送版本标签：

```powershell
git tag -a v0.1.0 -m "FlowTunnel v0.1.0"
git push origin v0.1.0
```

标签需采用 `vX.Y.Z` 或 `vX.Y.Z-rc.1` 等格式。全部平台测试通过后，工作流核对 SHA-256，创建 GitHub Release 并上传上述三种产物和校验文件。`v0.x.y` 及带预发布后缀的标签标记为预发布，正式版本标签从 `v1.0.0` 开始。

Windows 发布包包含可执行文件、WinDivert DLL/驱动、客户端启动器、服务安装与删除脚本、两端示例配置及第三方许可证。下载后按包内 `README.txt` 填写地址和生成的共享密钥。构建使用默认 `GITHUB_TOKEN`，发布 job 单独申请 `contents: write`，不需要额外配置 PAT。

也可在本地构建通过后打包：

```powershell
.\scripts\package-release.ps1 -Version v0.1.0
```

## 配置与运行

```powershell
.\bin\flowtunnel.exe genkey
```

将生成的同一个 Base64 密钥放入双方配置，不要使用示例占位符。

服务端 `server.toml`：

```toml
mode = "server"
listen = "0.0.0.0:18080"
key = "<32 字节随机密钥的 Base64>"
```

客户端 `client.toml`：

```toml
mode = "client"
endpoint = "myserver.example.com:18080"
key = "<与服务端相同的密钥>"
```

先检查配置，再在管理员 PowerShell 中分别启动服务端和客户端：

```powershell
.\bin\flowtunnel.exe check .\server.toml
.\bin\flowtunnel.exe run .\server.toml
```

```powershell
.\bin\flowtunnel.exe check .\client.toml
.\bin\flowtunnel.exe run .\client.toml
```

客户端应用直接访问 `10.200.0.1:目标端口`。服务端将该连接转发到 `127.0.0.1:目标端口`，因此目标服务必须监听回环地址或所有 IPv4 地址。
部署时需要让服务端公网 TCP 端口可达，并允许相应防火墙流量；程序不修改防火墙规则、路由或网卡配置。
不要同时运行多个客户端实例；现有路由必须能发送发往 `10.200.0.1` 的 IPv4 流量。
Ctrl+C 或进程自己的停止事件关闭进程及其 WinDivert 句柄。

## Windows 服务与开机启动

将发布包解压到固定目录并填好配置后，在管理员 PowerShell 中安装。服务以 LocalSystem 运行，安装成功后立即启动，并设置为系统开机自动启动。客户端和服务端使用同一脚本，以配置中的 `mode` 决定角色；同一台机器只运行一个客户端实例。

```powershell
.\install-service.ps1 -ConfigPath "$PWD\client.toml"
# 服务端也可使用：.\install-service.ps1 -ConfigPath "$PWD\server.toml"
Get-Service FlowTunnel
Stop-Service FlowTunnel
Start-Service FlowTunnel
.\remove-service.ps1
```

源码目录运行时显式指定 `-ExecutablePath "$PWD\bin\flowtunnel.exe"`。可通过 `-Name FlowTunnel-Client` 等名称安装不同角色；删除时使用同一个 `-Name`。安装脚本按角色创建所属防火墙规则，删除脚本停止服务并删除该规则，保留配置和日志。服务日志默认追加到配置所在目录的 `logs\<服务名>\stdout.log` 和 `stderr.log`，可用 `-LogDirectory` 指定绝对路径。安装后应保持可执行文件、WinDivert DLL/驱动及配置路径不变。

## 本地双端测试

在管理员 PowerShell 中执行：

```powershell
.\scripts\test-local.ps1 -Exe "$PWD\bin\flowtunnel.exe" -Results "$PWD\test-results\local"
```

测试同时启动双方，通过 `10.200.0.1` 访问本地随机端口上的真实 TCP/UDP 回显服务，检查 TCP 并发、完整字节流、半关闭、多个目标端口、拒绝连接、认证边界，以及 0～60000 字节 UDP 数据报和独立 UDP 会话。
TCP 与 Fake TCP 共用 `127.0.0.1:18080`，测试结果、双方日志、进程清理结果写入指定目录，测试密钥配置在结束时清理。
非管理员运行明确失败，不会将普通 socket 测试报告为 WinDivert 双端通过。

真实包级故障测试需要 Python `cryptography`，用临时测试密钥识别加密控制消息，逐项注入丢包：

```powershell
python -m pip install -r tests/requirements.txt
python tests/datagram_wire.py --exe "$PWD/bin/flowtunnel.exe" --results "$PWD/test-results/wire"
python tests/datagram_rotation.py --exe "$PWD/bin/flowtunnel.exe" --results "$PWD/test-results/rotation"
python tests/datagram_rotation.py --scenario overlap --exe "$PWD/bin/flowtunnel.exe" --results "$PWD/test-results/overlap"
```

在管理员终端运行这两项测试；测试仅处理其独立回环端口，配置密钥在结束时清理。

需要重复运行管理员测试时，可一次注册本工作区的固定测试任务：

```powershell
.\scripts\enable-test-authorization.ps1
.\scripts\test-authorized.ps1
```

注册需要一次 UAC。任务以当前用户的最高权限运行，固定调用本工作区的 `test-local.ps1`，不保存密码，没有自动触发器，执行上限五分钟。
任务在本机保留，测试结果写入 `test-results\local-cpp`；不再需要时执行 `scripts\revoke-test-authorization.ps1` 撤销。

## 数据路径与协议约束

- TCP 透明接入采用 WinDivert 官方 `streamdump` 示例中的入站反射方式，映射保留原始目标端口，并对本地源端口做会话级转换以避免不同目标连接冲突。
- Fake TCP SYN 使用实验 TCP option 标识，由 WinDivert 在 Windows TCP 协议栈之前识别。该标识仅用于分流；访问目标服务需要通过 PSK 认证。该 option 在 NAT/防火墙中的保留情况需要真实跨机验证。
- 两种传输均发送固定 HTTP 首包，Host 为 `speedtest.fkcucc.com`；之后使用独立方向的 AES-128-GCM 密钥。HTTP 首包后的内容不是完整 HTTP 会话，实际 ISP QoS 放行效果需要链路测试。
- HMAC-SHA256 认证握手，HKDF-SHA256 派生会话密钥；计数器和 nonce 按方向独立，每条 UDP 路径有独立密钥和 1024 个记录的滑动重放窗口。TCP 在服务端随机挑战后验证客户端的加密确认，才连接目标；UDP 在认证提交后打开目标 socket。PSK 握手没有前向保密。
- UDP 数据无外层可靠重传。握手可重试，数据报分片独立认证；缺片、重叠、超时及超出限额的数据报不交付应用。
- Fake TCP 对认证过的数据和控制记录延迟确认：累计序列进度达到 1 MiB，或首次待确认记录后经过 200 ms，先到者发送纯 ACK。期间发出的数据或控制包携带 `PSH|ACK`，成功发送后取消待发纯 ACK；纯 ACK 不触发 ACK。认证重复记录按相同策略限频，不重复交付应用。
- Fake TCP 的 SYN 和 SYNACK 携带窗口缩放值 8 与标准 MSS option。MSS 通告接收 TCP 载荷上限，双方按本地 MTU 和对端 MSS 限制分片及路径探测；没有 MSS 的握手仍按本地上限发送。SYN 窗口字段为未缩放的 65,535，后续窗口字段为 4,096，协商缩放后对应精确 1 MiB（1,048,576 字节）。发送与应用交付不等待窗口或 ACK。
- ACK 表示最高已观察到的序列末端，允许越过丢失片段；乱序不会使它回退。数据发送及应用交付不等待 ACK，没有发送窗口、载荷重传或按序等待。握手可重试且复用原序列范围，不影响后续数据序号。
- 客户端最近 5 秒有应用收发时，每秒发送带随机请求编号的认证保活；首个未响应请求持续 3 秒时，更换外层源端口并恢复路径。每条路径的请求与响应独立，旧路径 pong 不会清除新路径的故障状态。首次建连及无可用路径时的应用队列上限为 16 报/1 MiB；UDP 数据不重传。
- UDP 使用 FTD2 协议。96 字节 hello 包含 OPEN/RESUME、目标端口、128 位逻辑会话 ID、递增路径代数、256 位新随机数和 HMAC。每条新路径独立完成握手，完整 hello 与服务端响应参与密钥派生；同一次握手重传复用其响应和加密 Session。RESUME 要求原逻辑会话仍存活且目标端口一致，无法恢复时明确拒绝。客户端和服务端需要同步更新。
- 首次建连、主动轮换和故障恢复统一经过 PREPARE/READY、COMMIT/COMMITTED、CONFIRM/CONFIRMED。候选准备期间旧路径持续传输；服务端收到 COMMIT 后改走新路径发送，客户端收到 COMMITTED 后再切换发送，双方在交接期间接收两条路径。显式确认退役许可后，旧路径保留 2 秒接收尾包，注销其捕获规则并发送 TCP RST，再释放自身资源，帮助中间设备清理旧映射。控制消息幂等重试，旧代数的迟到控制不能改变当前路由；确认未完成时不继续叠加定期轮换。
- 客户端设置 `udp_path_lifetime_seconds` 控制主动轮换周期，默认为 60，允许 1～3600 的整数秒；每条路径采用该值上下约六分之一的随机偏移。只有应用活跃时发起定期轮换，候选准备失败后延迟重试。轮换保留目标 UDP socket、应用来源端口、数据报编号及重组缓存。服务端进程重启或逻辑会话已回收时，无法保留原目标 socket。
- 本地 IPv4 分片先重组，再提取 UDP 载荷；隧道分片重组每会话最多缓存 1024 个未完成数据报、4 MiB 分片载荷，从首片开始计时，3 秒超时。完整单片数据报直接交付；需要缓存时若槽位或字节额度不足，先淘汰最旧的未完成数据报，保留新到流量。已有数据报追加分片时，字节压力优先淘汰其它未完成组。
- 重组发生容量淘汰或超时回收时，每会话最多每 10 秒输出一次 `UDP reassembly` 聚合日志，关闭时补报未输出的事件。日志包含对端、目标端口、当前及峰值缓存组数/载荷字节数，以及累计的槽位淘汰、字节淘汰和超时回收数；正常收发不逐包记录这些事件。
- UDP 首次路径的初始分片载荷上限 1100 字节，进一步限制为本地出口 MTU 减去 77 字节。Windows 查询新出口接口 MTU，Linux/Android 查询新路由 `IP_MTU`。轮换路径各自继承本端旧发送路径的分片大小，并受新出口 MTU 与对端 MSS 限制；PREPARE/READY 分别验证两个方向计划使用的初始包大小。每 15 秒发送认证过的 1400/1500 字节路径探测，仅确认后提高载荷，不周期性回退已确认的分片大小。探测超时不会触发数据重传。中间路径 MTU 降低但本地接口和对端 MSS 未变化时，候选准备可能超时；自动降低继承值、ICMP 错误反馈及完整的 DPLPMTUD 黑洞恢复仍需扩展和跨机测试。
- 正常分片包含 13 字节数据报元数据、24 字节认证加密记录和 40 字节 IPv4/TCP 包头，共 77 字节开销。握手另有 TCP option。
- 每端最多 256 个逻辑 UDP 会话、512 条底层路径，每个逻辑会话最多同时持有两条路径；TCP 服务端最多 256 个并发连接。资源不足时延后轮换并保留现有路径。未关联的服务端候选在 5 秒内回收，公开握手重传不能延长其期限。队列和重组空间有上限，UDP 过载时可丢包。双向应用数据空闲两分钟，或两分钟未收到认证过的对端记录时回收逻辑会话；隧道保活和路径探测不刷新应用空闲时间。服务端明确拒绝未知逻辑会话的恢复时，客户端保留失败映射并提示重开应用流，避免同一应用流反复创建目标 socket。

## 当前边界

仅支持客户端主动访问服务端本机 IPv4 TCP/UDP。ICMP、IPv6、广播、服务端主动连接客户端、保留原始来源 IP、GUI，以及进一步的生产性能优化不在本原型中。
加密算法在 Windows 使用 CNG，在 Linux/Android 使用 OpenSSL 3；自定义握手、记录格式和 Fake TCP 状态机尚未经过第三方安全审查。
本地双端通过只能证明当前机器上的数据路径，不能替代两台机器、真实 NAT/防火墙、动态公网 IP 变化及 ISP 链路验证。

## TCP 31828 远端测试服务

```powershell
.\scripts\server-control.ps1 -Action Start
.\scripts\server-control.ps1 -Action Probe
.\scripts\server-control.ps1 -Action Lifetime
.\scripts\server-control.ps1 -Action Stop
```

该固定操作复用已注册的管理员测试入口，启动独立的最高权限任务运行服务端和测试服务。服务端监听 `0.0.0.0:31828`，Windows 防火墙规则只允许此程序的 TCP 31828 入站。
HTTP 18082、UDP 回显 18083、TCP 回显 18084 绑定回环地址，通过虚拟 IP 访问。Stop 关闭服务端和测试进程，并清理其防火墙规则。
Lifetime 使用独立的最高权限任务运行固定的 UDP 寿命回归，执行上限二十分钟，没有自动触发器。测试通过当前 31828 服务端访问自身的随机回环目标，持续六百六十秒检查双向、仅发送和仅接收会话的目标来源端口；随后检查应用空闲回收及恢复。结果和进度写入 `test-results\udp-lifetime`。撤销测试授权时也会删除该任务。
客户端压缩包位于 `bin\flowtunnel-client-31828.zip`，包含相应密钥配置，按包内 README 操作。公网 TCP 31828 需要由路由器/ISP 映射到本机；本机探测不能替代公网两端验证。
客户端启动器按实际进程识别客户端。没有对应进程的防火墙规则自动清理；已有客户端时显示 PID 和路径，由用户确认是否停止再启动。每次启动的规则独立命名，退出时只清理自己的规则。

TCP 错误日志包含源地址、目标端口、连接阶段和存活毫秒数。双向转发错误按完成顺序标出 `primary` 和 `secondary`，分别保留 `plain_to_tunnel` / `tunnel_to_plain` 方向、失败的读写阶段，以及原始错误类别和数值。`primary` 是首先完成的失败；另一方向的错误可能来自随后的取消，也可能是独立故障。

客户端保持运行时，可以单独检查并发 UDP：

```powershell
python .\remote_probe.py --udp-only --sessions 4 --rounds 20 --results "$PWD\udp-result.json"
```

该命令通过四个独立会话交换 240 个数据报，记录每个会话的源端口和每报发送、接收、匹配结果及耗时。单个会话在首个错误后停止，其他会话的结果仍全部收集；探针不重试数据，也不将丢包报告为通过。socket 的十秒超时约束单次 I/O，持续传输不受额外的 Future 总时限影响。
