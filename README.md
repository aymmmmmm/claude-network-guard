# Claude 网络守护

Claude 网络守护是配合 Shadowrocket 使用的 macOS 菜单栏工具。它分别核对 Claude 网页和 API 看到的出口地址。发现地址变化、隧道断开或检查失败时，守护会拒绝新的受保护连接并关闭已有连接。确认原出口恢复后，才会重新放行。

**保护范围**仅限通过守护命令启动的本机 Claude Code CLI 及其子进程。普通终端会话、Claude Desktop、浏览器和 SSH 远程进程不受这条代理链路控制。受保护会话只允许访问配置列出的域名，Git 和远程 MCP 等工具可能需要在独立终端运行。

## 1.2.0 功能

| 功能 | 工作方式 |
| --- | --- |
| 固定出口 | 并行核对 `claude.ai` 和 `api.anthropic.com`，两个入口都需要与本机保存的美国公网 IPv4 一致 |
| 断流与恢复 | 正常时每轮结束约 180 秒后复查，阻断时约 4 秒后重试。放行结果最多有效 210 秒，包含 Mac 睡眠时间 |
| 隐私与版本 | 每分钟离线检查 12 项 Claude Code 隐私和更新开关。发现版本、设置或读取状态变化时记录并提示，保留最近 50 条变化 |
| 按需诊断 | 查看出口、HTTPS 延迟、DNS、WebRTC 和中断记录。公网诊断会向外部检测服务发起请求 |

网络切换或 Mac 唤醒会触发复查。若出口在两轮检查之间变化，且系统没有发出网络变化事件，守护可能要等到下次检查才发现异常。

## Mac 快速开始

需要 Apple Silicon Mac、macOS 13 或更新版本、Xcode 命令行工具、Shadowrocket，以及终端可找到的 `claude` 命令。

### 1. 核对本机配置

打开 Shadowrocket 的 TUN 连接，将全局路由设为「配置」。当前代码预设的配置文件是 `Shadowrocket-Mac-Oregon-断流熔断.conf`，本地 HTTP 代理是 `127.0.0.1:1082`。使用其他配置时，先核对 [guard.py](guard.py) 中的 `PROFILE` 和 `UPSTREAM`。仓库不提供节点、订阅或出口基准。

### 2. 构建并记录首次基准

在仓库根目录运行构建命令。构建脚本会对应用进行本地签名。

```sh
./build.sh
```

**仅首次部署**时，先人工确认正在使用预期出口，再运行以下命令。两个入口必须返回同一个美国公网 IPv4。`pin` 不会覆盖已有基准。

```sh
/usr/bin/python3 -B ./guard.py pin
```

### 3. 启动并验证

在仓库根目录打开刚构建的应用。

```sh
open "./Claude 网络守护.app"
```

等守护面板显示「已放行」后，运行以下命令检查当前出口和隔离环境中的 API 连通性。

```sh
/usr/bin/python3 -B ./guard.py check
/usr/bin/python3 -B ./guard.py self-test
```

从盾牌菜单选择「复制 Claude Code 保护启动命令」，在工作项目的终端里粘贴执行。退出守护会关闭本地转发，再次打开后需要重启受保护的会话。

## 隐私检查

在 Mac 上从盾牌菜单选择「复查隐私与版本」打开明细。监测器解析用户设置文件和自身的环境变量，只保留 12 项开关的状态及版本、检查信息。**0/12 表示没有发现显式配置**，无法据此判断实际会话行为。监测器不改写 Claude 设置，也不采集会话内容。

Linux 可以独立运行 [privacy_watch.py](privacy_watch.py)。以下命令在当前用户的本机目录建立或更新检查基准，并显示最近一次结果。

```sh
python3 -I -B ./privacy_watch.py timer
python3 -I -B ./privacy_watch.py status
```

[privacy-linux/](privacy-linux/) 提供 systemd 用户服务、定时器和可选的命令包装脚本。完整网络状态依赖主机已有的 `claude-env-monitor`。Mac 和 Linux 各自保存记录，互不传输。更多命令见[使用说明](使用说明.md#隐私与版本)。

## 运行测试

在仓库根目录使用 Python 3.9 或更新版本。测试使用临时文件，不需要 Claude 账号或真实配置。

```sh
python3 -B -m unittest -q test_privacy_snapshot test_privacy_watch
```

## 可选的 PF 规则

`pf-killswitch/` 是独立的 macOS 防火墙脚本，构建和启动应用都不会执行它。规则只覆盖列出的网段和隧道接口。安装脚本会修改系统的 `/etc/pf.conf` 并加载启动服务。卸载脚本在有首次安装备份时会覆盖整份配置，可能丢失后来添加的其他规则。操作前请先核对本机规则并单独备份当前配置。
