# Claude 网络守护

一个与 Shadowrocket 配合使用的 macOS 菜单栏工具。它核对 Claude 的固定出口，提供本机网络检查，并在连接异常时暂停通过保护命令启动的本机 Claude Code 会话。

- 查看固定线路状态、处理建议和本机检测结果。
- 在常用浏览器里按需检测 WebRTC 地址。
- 出口检查失败时关闭受保护的连接，复查通过后恢复。

目前面向 Apple Silicon Mac，需要 macOS 13 或更新版本和 Xcode 命令行工具。当前版本的 Shadowrocket 配置文件名和本地代理端口针对原始部署，可在 `guard.py` 中查看。

## 构建

```sh
./build.sh
```

打开生成的 `Claude 网络守护.app`。初次部署需要先确认 Shadowrocket 的达拉斯配置已生效，再在终端记录两个 Claude 入口实测一致的地址。

```sh
/usr/bin/python3 -B ./guard.py pin
```

查看[使用说明](使用说明.md)了解保护范围、浏览器检测和登录启动。
