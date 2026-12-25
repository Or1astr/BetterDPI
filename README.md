# BetterDPI

BetterDPI is a LuCI plugin for local traffic analysis on OpenWrt, using Netify to identify device, application, and website traffic.

BetterDPI 是用于 OpenWrt 的本地流量分析 LuCI 插件，通过 Netify 识别设备、应用和网站流量。

## 当前源码 V0.6.0

在「状态 → BetterDPI → 流量分析 → 存储设置」点击「清空历史记录」，确认后清除这台路由器上所有设备、所有时段的流量明细与累计统计。配置和 Anti-PCDN 防护记录保持不变。
一个 `betterdpid` 常驻进程读取 Netify 本地事件，负责流量统计和可选的 Anti-PCDN。C++17 管理连接、报表与策略，C 处理逐包转发。路由器无需安装 Python。LuCI 菜单、原有设置和 SQLite 数据路径保持不变。

| OpenWrt | X86_64 | ARM64 |
| --- | --- | --- |
| 24.10 | [IPK](https://github.com/Or1astr/BetterDPI/releases/download/V0.6.0/BetterDPI-openwrt-24.10-x86_64.ipk) | [ARM64 安装包](https://github.com/Or1astr/BetterDPI/releases/download/V0.6.0/BetterDPI-openwrt-24.10-ARM64.tar.gz) |
| 25.12 | [APK](https://github.com/Or1astr/BetterDPI/releases/download/V0.6.0/BetterDPI-openwrt-25.12-x86_64.apk) | [ARM64 安装包](https://github.com/Or1astr/BetterDPI/releases/download/V0.6.0/BetterDPI-openwrt-25.12-ARM64.tar.gz) |

按 OpenWrt 版本和处理器架构选择。ARM64 解压后执行 `sh install.sh`，脚本会识别固件并校验安装包。支持范围与安装命令见[安装指南](INSTALL.md)。

从 0.5.x 首次升级需[按架构安装](INSTALL.md)。逐包功能随主包提供，沿用原有启用状态。只在自动模式、直接转发出口和连接身份均已确认时执行。VPN、代理、已识别的实时音视频和放行名单优先通行。

V0.6.0 uses a single C++17 service and a C packet-processing thread. Choose X86_64 or ARM64 for your OpenWrt series. On ARM64, unpack the archive and run `sh install.sh`. [Installation and upgrades](INSTALL.md) · [Architecture and local tests](netify-stats/README.md#代码结构与维护边界) · [GitHub Releases](https://github.com/Or1astr/BetterDPI/releases)

## Features

- Analyze traffic by device, application, and website in LuCI, with paginated rankings and drill-down views.
- View download and upload trends in a mobile-friendly interface.
- Bind an actual router interface manually to track its RX/TX traffic separately from device statistics.
- Browse recorded interface history independently of the interface currently being measured.
- Keep statistics locally in `/tmp`; they are cleared on reboot. Set a maximum storage size or leave it unlimited.
- Pause and resume traffic analysis without deleting existing history.
- Follow LuCI's English, Simplified Chinese, or Traditional Chinese language setting.
- Supplement Netify's native identification with community classification rules while preserving their sources.
- Inspect matching rules and reasons for ambiguous or unidentified applications in the application details.
- Use observed protocols to categorize otherwise unidentified traffic, with shared infrastructure distinguished from application identification.
- Choose the current hour, 24 hours or 7 days. Totals, rankings and trends share that period. The default is 7 days.
- Search applications and domains, focus on a service or find a device by name, MAC address or IP. Expand traffic reconciliation to compare WAN observations with interface counters.
- Inspect collection health and troubleshooting guidance, distinguishing unidentified applications from traffic that could not be attributed to devices.
- Manually check for a newer GitHub Release and install it from the page after confirmation, with download verification and upgrade status.

## 功能特性

- 在 LuCI 中按设备、应用和网站分析流量，支持排行榜分页及逐级查看明细。
- 在适配手机的界面中查看下载和上传趋势。
- 手动绑定路由器的实际接口，单独统计其 RX/TX 流量，不与设备统计相加。
- 独立查看已有接口历史，无需切换当前采集接口。
- 统计数据仅保存在本机 `/tmp`，重启后清空；可设置最大存储容量，也可不设上限。
- 可暂停或恢复流量分析，暂停时保留已有历史数据。
- 跟随 LuCI 的英文、简体中文或繁体中文语言设置。
- 使用社区分类规则补充 Netify 的原生识别，并保留规则来源信息。
- 在应用明细中查看命中规则，以及多义规则或未识别结果的原因。
- 扩充 AI 等服务域名规则；无域名流量按已知协议分类，并区分共享基础设施归属与应用识别。
- 总量、排行和曲线共用统计时段，可选本小时、24 小时或 7 天，默认 7 天。
- 可搜索应用和域名，按名称、MAC 或 IP 查找设备。展开「流量对账」时才查询 WAN 明细。
- 查看采集状态与排查建议，区分应用未识别和未能计入设备统计的流量。
- 在页面手动检查 GitHub 新版本，确认后校验、安装，并查看升级结果。

## Installation

Use the [installation guide](INSTALL.md) to check your architecture, verify the package and upgrade in place. Keep the existing Netify configuration on a working installation. The following setup steps apply to new installations.

## Netify setup and first use

1. Configure the LAN capture interface in `/etc/config/netifyd`. You can check the LAN device name with `uci -q get network.lan.device`. For manual interface configuration, set these entries in the existing `config netifyd` section, replacing `br-lan` with the actual LAN device:

   ```uci
   option enabled '1'
   option autoconfig '0'
   list internal_if 'br-lan'
   ```

2. Set the following entries in the corresponding sections of `/etc/netifyd.conf`, using the [Netify configuration example](netify-stats/netifyd.conf):

   ```ini
   [netifyd]
   enable_sink = no
   upload_nat_flows = yes
   export_json = yes

   [socket]
   listen_path[0] = /var/run/netifyd/netifyd.sock
   dump_unknown_flows = yes

   [protocols]
   all = include
   ```

3. Apply the Netify configuration:

   ```sh
   /etc/init.d/netifyd enable
   /etc/init.d/netifyd restart
   ```

4. Log in to LuCI and open **Status → BetterDPI → Traffic analysis** (`/cgi-bin/luci/admin/status/betterdpi/traffic`). Turn on **Traffic analysis** to start Netify and the statistics collector. Generate some traffic from a LAN device, then refresh the page to view the device, application, and website statistics.
5. To collect interface RX/TX statistics, select the router's actual interface under **Interface traffic** and click **Confirm and save**.

See the [detailed documentation](netify-stats/README.md) for storage settings and statistics behavior, [rule sources and rebuilding](netify-stats/rules/README.md), and [interface configuration in the OpenWrt Netify package](https://github.com/openwrt/packages/blob/openwrt-24.10/net/netifyd/files/netifyd.config).

## 安装

请查看[按架构安装与升级](INSTALL.md)。已配置并运行 Netify 的设备可直接核对原有设置。首次安装按以下步骤操作。

## 配置 Netify 与首次使用

1. 在 `/etc/config/netifyd` 中配置 LAN 采集接口。可运行 `uci -q get network.lan.device` 查看 LAN 设备名。手动配置接口时，在已有的 `config netifyd` 段中设置以下选项，并将 `br-lan` 替换为实际 LAN 设备名：

   ```uci
   option enabled '1'
   option autoconfig '0'
   list internal_if 'br-lan'
   ```

2. 参照 [Netify 配置示例](netify-stats/netifyd.conf)，在 `/etc/netifyd.conf` 对应段中设置以下项目：

   ```ini
   [netifyd]
   enable_sink = no
   upload_nat_flows = yes
   export_json = yes

   [socket]
   listen_path[0] = /var/run/netifyd/netifyd.sock
   dump_unknown_flows = yes

   [protocols]
   all = include
   ```

3. 应用 Netify 配置：

   ```sh
   /etc/init.d/netifyd enable
   /etc/init.d/netifyd restart
   ```

4. 登录 LuCI，打开 **状态 → BetterDPI → 流量分析**（`/cgi-bin/luci/admin/status/betterdpi/traffic`），开启 **流量分析**，启动 Netify 与统计采集器。让一台 LAN 设备产生流量后，刷新页面查看设备、应用和网站统计。
5. 如需统计网卡 RX/TX 流量，在 **接口流量** 中选择路由器的实际接口，再点击 **确定保存**。

存储设置与统计口径见 [详细文档](netify-stats/README.md)，分类规则见 [规则来源与重建](netify-stats/rules/README.md)，采集接口配置项见 [OpenWrt Netify 软件包配置](https://github.com/openwrt/packages/blob/openwrt-24.10/net/netifyd/files/netifyd.config)。

WAN/VPN 计量口径、去重边界和外部采集接口配置见 [详细说明](netify-stats/README.md#wan--vpn-独立计量v032)。各账独立，历史差额不会自动补回。
