# 安装与升级 BetterDPI 0.6.0

## 选择匹配的安装包

运行 `grep -E '^DISTRIB_(RELEASE|ARCH)=' /etc/openwrt_release`。以固件报告的包架构为准。即使 CPU 属于 Cortex-A53，运行通用 ARM64 固件时也要选 `aarch64_generic`。

| DISTRIB_ARCH | OpenWrt 24.10 | OpenWrt 25.12 |
| --- | --- | --- |
| `x86_64` | `BetterDPI-openwrt-24.10-x86_64.ipk` | `BetterDPI-openwrt-25.12-x86_64.apk` |
| `aarch64_generic` | `BetterDPI-openwrt-24.10-aarch64_generic.ipk` | `BetterDPI-openwrt-25.12-aarch64_generic.apk` |
| `aarch64_cortex-a53` | `BetterDPI-openwrt-24.10-aarch64_cortex-a53.ipk` | `BetterDPI-openwrt-25.12-aarch64_cortex-a53.apk` |

从本地构建目录或对应的 [GitHub Release](https://github.com/Or1astr/BetterDPI/releases) 取一个匹配的软件包和同一批生成的 `SHA256SUMS`。版本名和固定名各有一个附件，内容相同。0.5.x 的 `-all` 包只适用于旧版本。若目标名称不存在，请核对版本和固件，避免强制跨架构安装。

## 保留设置和数据升级

从 0.5.x 到 0.6.0 首次升级需手动安装。旧版更新器只认识通用包清单。包名沿用 `luci-app-netify-stats`，直接覆盖安装，保留以下内容。

| 文件 | 用途 |
| --- | --- |
| `/etc/netify-stats.json` | 分析开关、接口绑定和存储上限 |
| `/etc/betterdpi-anti-pcdn.json` | 模式、接口、放行名单、评分和租约期限 |
| `/tmp/netify-stats/stats.db` | 现有统计与归档，继续使用 SQLite v5 |
| `/tmp/betterdpi-anti-pcdn/` | 运行状态、逐连接日志和短期历史，受轮换与有效期限制 |

升级会短暂停止插件、重载 rpcd。升级期间可能出现采集缺口。**不要为了插件升级重启路由器**，重启会清空 `/tmp`。程序不会替你修改 Netify 或代理配置。安装包不再依赖 Python，已有的解释器及其他应用依赖保持原样。

如果旧版曾单独安装逐包模块，先记录 `/etc/init.d/betterdpi-inline enabled` 的返回值和实际运行状态，再用旧脚本 `/etc/init.d/betterdpi-inline stop` 停止旧进程，保留原来的开机开关。保留旧包及独立组件备份以便回退。新版的同名脚本控制内置逐包线程。不要在 0.6.0 上再安装旧版的独立模块。

将所选包和校验文件放在同一个目录。以下命令在该目录执行，只选择当前固件对应的固定名附件。非官方 APK 使用单次 `--allow-untrusted`，应先核实来源及校验和。发布页提供的 SHA-256 可核对文件完整性，发布者身份仍需由可信渠道确认。

```sh
(
    set -eu
    . /etc/openwrt_release
    case "$DISTRIB_ARCH" in
        x86_64|aarch64_generic|aarch64_cortex-a53) ;;
        *) echo 'No matching BetterDPI architecture' >&2; exit 1 ;;
    esac
    case "$DISTRIB_RELEASE" in
        24.10.*) pkg="BetterDPI-openwrt-24.10-$DISTRIB_ARCH.ipk" ;;
        25.12.*) pkg="BetterDPI-openwrt-25.12-$DISTRIB_ARCH.apk" ;;
        *) echo 'No matching OpenWrt series' >&2; exit 1 ;;
    esac
    test -f "$pkg"
    line=$(awk -v name="$pkg" '$2 == name { print; n++ } END { exit(n != 1) }' SHA256SUMS)
    printf '%s\n' "$line" | sha256sum -c -
    case "$pkg" in
        *.ipk) opkg update && opkg install "./$pkg" ;;
        *.apk) apk update && apk add --allow-untrusted "./$pkg" ;;
    esac
)
```

## 首次使用和检查

按 [Netify 配置说明](README.md#配置-netify-与首次使用) 确认 LAN 采集、本地 socket 与 JSON 导出。开启分析后，进入 **状态 → BetterDPI → 流量分析**。总量、排行与曲线共用统计时段，默认七天。WAN 分账需要 Netify 外部接口事件，详情见 [WAN 与 VPN 计量](netify-stats/README.md#wan--vpn-独立计量v032)。

```sh
/usr/sbin/betterdpid --version
/etc/init.d/netify-stats status
ubus call netify-stats summary '{"hours":1,"trend":"hour","expanded":"{}"}'
ubus call betterdpi-anti-pcdn status
```

统计开启时，检查 `collector.connected`、已完成时段和原有设置。防护在 **状态 → BetterDPI → Anti-PCDN** 独立控制，新安装默认关闭。观察模式只记录判断，自动模式才允许执行。检查 `runtime.execution_readiness` 和 `runtime.inline.active` 区分按连接执行与逐包处理。诊断结果可能含设备及连接标识，保留在路由器上。

### 可选的逐包处理

自动模式下，先确认使用 fw4、nftables 和连接跟踪计数，具备与运行内核匹配的 NFQUEUE、XFRM 表达式和用户态队列库。常用包包括 `kmod-nft-queue`、`kmod-nfnetlink-queue`、`kmod-nft-xfrm` 和 `libnetfilter-queue1`。明确启用时执行以下命令。

```sh
/etc/init.d/betterdpi-inline enable
/etc/init.d/betterdpi-inline start
/etc/init.d/betterdpi-inline status
```

如需停用，依次执行 `/etc/init.d/betterdpi-inline stop` 和 `/etc/init.d/betterdpi-inline disable`。普通统计和逐连接检测仍由主服务管理。VPN、代理、放行名单和可识别的实时音视频优先放行。[执行边界与验证](docs/anti-pcdn-design.md)

## 之后的升级

0.6.0 的“应用更新”按 OpenWrt 系列和包架构选择 schema 2 清单中的稳定版本。手动检查、确认后再下载安装。页面轮询不会自动访问 GitHub。应用内的 APK 安装只使用已校验的本地文件，缺少新依赖时需要先从系统软件源补齐。

命令兼容性依据：[OpenWrt opkg URL 处理](https://github.com/openwrt/opkg-lede/blob/38eccbb1fd694d4798ac1baf88f9ba83d1eac616/libopkg/opkg_download.c#L316)、[OpenWrt 25.12.5 的 apk 版本](https://github.com/openwrt/openwrt/blob/v25.12.5/package/system/apk/Makefile)、[对应 apk add 的本地文件处理](https://github.com/alpinelinux/apk-tools/blob/b5a31c0d865342ad80be10d68f1bb3d3ad9b0866/src/app_add.c)。
