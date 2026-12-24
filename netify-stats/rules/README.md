# 本地分类规则来源

规则用于“域名归属到应用”的报表分类，不是防火墙或 DNS 拦截规则。不会更改网络放行策略，不会解密连接，也不覆盖数据库原始应用名和主机名。优先保留 Netify 识别的具体应用。通用云平台或厂商标签只说明服务提供方。

| 来源 | 固定提交或实测日期 | 纳入规则 | 许可原文 |
| --- | --- | ---: | --- |
| [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) | eed93f0164d3309ec4e987dbac484223820e1b14 | 24,056 | COMMUNITY-LICENSE（MIT） |
| [NextDNS/services](https://github.com/nextdns/services) | 4b73ad9798dc4f75842c9e21c1c45b04be524412 | 16 | NEXTDNS-LICENSE（MIT） |
| [BetterDPI 人工复核的 iCloud Drive 端点](https://github.com/ProxymanApp/Proxyman/issues/594) | 2022-12-09 | 1 | 仅记录公开实测的主机名 |

当前规则库包含 1,259 条精确匹配和 22,814 条后缀匹配，共 24,073 条规则、1,461 个应用或服务标签。JSON 大小为 732,425 字节。多义规则保留候选，报表显示命中规则的来源。JSON 的 `sources`、`default_rule_source` 和 `rule_sources` 保存来源及规则级出处，RPC 通过 `rules_sources` 返回来源列表。

## 筛选策略与已知收益

R10 只将 `cu-cn-north00002.gala.convection.cn` 精确归入 `community:icloud`，显示为 iCloud。依据是公开的 iCloud Drive 上传复测记录。此规则不覆盖父域、同级节点、子域或其他厂商的共享存储域名。Netify 明确识别的应用和 VPN 协议优先。这个标签用于标注服务关联，不能单凭它推断具体 App、文件、账户或是否为设备备份。[公开复测记录](https://github.com/ProxymanApp/Proxyman/issues/594)

DLC 常规导入仍跳过泛分类、广告标记、include/regexp/keyword 等不适合直接做归属的条目。部分 AI 服务仅出现在 `category-ai-cn` 和 `category-ai-!cn` 中，此次通过 `build_rules.py` 的 `REVIEWED_DLC_SERVICES` 定向补入其中 66 条已审查域名，覆盖 Kimi/Moonshot、Qwen、MiniMax、Mistral、OpenRouter、Ollama、Midjourney、GLM、Kling AI、Dify 等服务。未整批导入类别或展开 include；`reviewed_rule_files` 记录每条补充规则的来源文件。若上游删掉白名单域名，构建失败，须重新审查。

NextDNS 本来用于服务拦截，不能整库拿来当归属证据。此次扩充已审查的品牌域名，最终纳入 16 条，覆盖 9GAG、BeReal、eBay、Pinterest、Snap、Steam、TikTok、Tinder。新增规则遇到已有 exact、父 suffix 或更具体的子规则时跳过，保留原归属和歧义。未新增共享 CDN 父域名、广告服务、泛 Fediverse 集合、local 名称、明显笔误或短链接规则。

## 报表如何判断归属

- 先处理明确的 VPN 协议，避免把隧道端点当作内部应用。具体原生服务保留优先级，例如 Apple Mail 和 iCloud 私密转送不会因使用 iCloud 域名而并入 iCloud。
- 只有 Cloudflare、AWS、腾讯云、阿里云等通用平台标签时，归入基础设施。独立的具体服务域名可以细化通用云平台归属。多义规则不挑选租户。
- 腾讯、字节跳动等厂商标签计入“仅域名、厂商或基础设施”。在腾讯规则范围内，BetterDPI 单独核对 `weixin.qq.com`、`wx.qq.com`、`wechat.com`、`weixin.com` 和 `servicewechat.com` 的域名边界。精确规则和更具体的冲突规则优先。微信服务也可能由浏览器或其他应用访问。
- 只合并明确等价的服务标识，例如 Netify 与域名规则中的 iCloud 和 iTunes。原始记录保持不变。已归档的旧标签可以合并或降低识别层级，已删除的域名无法恢复。旧的腾讯汇总不能追溯分拆成微信。
- 无有效域名时按已观测的协议分类。只知道 IP、端口或流量大小时不推测应用。

这些功能不增加网络探测、DNS 查询、规则订阅或后台任务。规则更新也会影响已有历史的报表分类，数据库原始字段不因此改写。已用代表性域名、伪装后缀、协议混合和字节守恒测试验证。协议可识别时仍会标明应用未识别。

## 可重建过程

分别取得上述两个仓库的固定提交，将工作目录指定为 DLC_CHECKOUT 与 NEXTDNS_CHECKOUT。在项目目录运行：

```sh
python3 build_rules.py /path/to/DLC_CHECKOUT /path/to/output-rules \
  --nextdns-source /path/to/NEXTDNS_CHECKOUT
```

脚本从 Git 读取完整提交号。若使用通过固定提交 URL 取得的源码归档而非 Git checkout，额外提供：

```sh
--revision eed93f0164d3309ec4e987dbac484223820e1b14 \
--nextdns-revision 4b73ad9798dc4f75842c9e21c1c45b04be524412
```

NextDNS 源码不可用时，可用 `--pinned-nextdns` 替代 `--nextdns-source` 和 `--nextdns-revision`，复用固定版本已审核的域名及许可。

显式版本参数用于记录归档来源。完整构建应同时输出 `community-rules.json`、`COMMUNITY-LICENSE` 和 `NEXTDNS-LICENSE`。构建器在处理 DLC 和可选的 NextDNS 数据之后调用 `add_reviewed_endpoints()`，将精确主机名及 `betterdpi-reviewed` 来源写入规则库。若上游已有重叠归属，构建会停止，要求重新审核。省略 NextDNS 时仍会加入人工复核的端点。运行时只读取本地规则。
