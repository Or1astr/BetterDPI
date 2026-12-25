# BetterDPI V0.6.2

| OpenWrt | X86_64 | ARM64 |
| --- | --- | --- |
| 24.10 | [IPK](@DOWNLOAD@/BetterDPI-openwrt-24.10-x86_64.ipk) | [ARM64 安装包](@DOWNLOAD@/BetterDPI-openwrt-24.10-ARM64.tar.gz) |
| 25.12 | [APK](@DOWNLOAD@/BetterDPI-openwrt-25.12-x86_64.apk) | [ARM64 安装包](@DOWNLOAD@/BetterDPI-openwrt-25.12-ARM64.tar.gz) |

运行 `uname -m` 确认架构。`x86_64` 选 X86_64，`aarch64` 选 ARM64。ARM64 下载后解压，在解压目录运行 `sh install.sh`。已安装 0.6.x 的用户可以直接使用 LuCI 的「应用更新」。

每个 OpenWrt 系列只编译一份 ARM64 核心。安装脚本自动选择与固件匹配的原生包，保留系统架构校验。附件中的带版本号文件供更新器使用。

[安装与升级](https://github.com/Or1astr/BetterDPI/blob/V0.6.2/INSTALL.md) · [SHA256SUMS](@DOWNLOAD@/SHA256SUMS)
