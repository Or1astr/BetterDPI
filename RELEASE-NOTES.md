# BetterDPI V0.5.0

### 流量统计

- 新增流量对账，分别展示接口、WAN、设备和隧道的收发量。设备和应用排行标出经路由核实的隧道流量。
- 接入内核连接事件，改进短连接归属、重复报告去重和迟到数据的时间校正。曲线区分采集中断、等待识别和设备归属不完整。
- 更改统计时段时曲线自动跟随。选择本小时可查看从整点开始的分钟数据。

### Anti-PCDN

- 通用包包含 R12.1 按连接上行防护，改进多对端交接与间歇性恢复上传的判断。自动模式默认关闭，VPN、代理和放行名单优先通行。
- R14.2 逐包模块的源码、构建脚本和隔离内核测试随本版提供。通用 IPK/APK 不内置平台相关的原生模块，详见[构建与依赖](https://github.com/Or1astr/BetterDPI/blob/V0.5.0/docs/anti-pcdn-design.md#r14-转发路径与身份确认)。

### 安装与升级

| OpenWrt | 安装包 |
| --- | --- |
| 24.10 | [IPK](https://github.com/Or1astr/BetterDPI/releases/download/V0.5.0/BetterDPI-openwrt-24.10-all.ipk) |
| 25.12 | [APK](https://github.com/Or1astr/BetterDPI/releases/download/V0.5.0/BetterDPI-openwrt-25.12-all.apk) |

带有“应用更新”入口的版本可在 LuCI 中检查并确认升级。手动安装时，请从本页下载对应的包和 `SHA256SUMS`。升级会短暂中断采集，完成后刷新 LuCI。[安装说明](https://github.com/Or1astr/BetterDPI/blob/V0.5.0/INSTALL.md)
