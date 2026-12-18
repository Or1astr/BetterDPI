# 本地分类规则来源

规则用于“域名归属到应用”的报表分类，不是防火墙或 DNS 拦截规则。不会更改网络放行策略，不会解密连接，也不覆盖数据库原始应用名和主机名。Netify 已识别的原生应用始终优先。

| 来源 | 固定提交或实测日期 | 纳入规则 | 许可原文 |
| --- | --- | ---: | --- |
| [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) | 5b6a77d14fb904a1255f02e2e1b2bcc36ed31f83 | 23,878 | COMMUNITY-LICENSE（MIT） |
| [NextDNS/services](https://github.com/nextdns/services) | 4b73ad9798dc4f75842c9e21c1c45b04be524412 | 17 | NEXTDNS-LICENSE（MIT） |
| [BetterDPI 人工复核的 iCloud Drive 端点](https://github.com/ProxymanApp/Proxyman/issues/594) | 2022-12-09 | 1 | 仅记录公开实测的主机名 |

当前规则库包含 1,236 条精确匹配和 22,660 条后缀匹配，共 23,896 条规则、1,442 个应用或服务标签。JSON 大小为 725,697 字节。多义规则保留候选，报表显示命中规则的来源。JSON 的 `sources`、`default_rule_source` 和 `rule_sources` 保存来源及规则级出处，RPC 通过 `rules_sources` 返回来源列表。

## 筛选策略与已知收益

R10 只将 `cu-cn-north00002.gala.convection.cn` 精确归入 `community:icloud`，显示为 iCloud。依据是公开的 iCloud Drive 上传复测记录。此规则不覆盖父域、同级节点、子域或其他厂商的共享存储域名。Netify 明确识别的应用和 VPN 协议优先。这个标签用于标注服务关联，不能单凭它推断具体 App、文件、账户或是否为设备备份。[公开复测记录](https://github.com/ProxymanApp/Proxyman/issues/594)

DLC 常规导入仍跳过泛分类、广告标记、include/regexp/keyword 等不适合直接做归属的条目。部分 AI 服务仅出现在 `category-ai-cn` 和 `category-ai-!cn` 中，此次通过 `build_rules.py` 的 `REVIEWED_DLC_SERVICES` 定向补入其中 52 条已审查域名，覆盖 Kimi/Moonshot、Qwen、MiniMax、Mistral、OpenRouter、Ollama、Midjourney、GLM、Kling AI、Dify 等服务。未整批导入类别或展开 include；`reviewed_rule_files` 记录每条补充规则的来源文件。若上游删掉白名单域名，构建失败，须重新审查。

NextDNS 本来用于服务拦截，不能整库拿来当归属证据。此次扩充已审查的品牌域名，最终纳入 17 条，覆盖 9GAG、BeReal、eBay、Pinterest、Snap、Steam、TikTok、Tinder。新增规则遇到已有 exact、父 suffix 或更具体的子规则时跳过，保留原归属和歧义。未新增共享 CDN 父域名、广告服务、泛 Fediverse 集合、local 名称、明显笔误或短链接规则。

运行时额外区分已存在的共享基础设施规则：AWS、Cloudflare Workers/Pages/R2、Azure、Akamai、Tencent Cloud 及部分 Google 托管/API 后缀只说明服务商，不代表其租户应用；更具体的独立应用规则和 Netify 原生识别仍优先。只有 IP 或无域名的流量可根据已观测的协议归为 TLS、QUIC、DNS 等，明确保持“应用未识别”；没有证据的仍保留未识别，不按 443 端口、IP 相邻关系或流量大小猜应用。

这些功能不增加网络探测、DNS 查询、规则订阅或后台任务。规则更新也会影响已有历史的报表分类，数据库原始字段不因此改写。已用代表性域名、伪装后缀、协议混合和字节守恒测试验证，尚无本次用户真实流量样本，不能给出实际 Unknown 下降百分比。

## 可重建过程

分别取得上述两个仓库的固定提交，将工作目录指定为 DLC_CHECKOUT 与 NEXTDNS_CHECKOUT。在项目目录运行：

```sh
python3 build_rules.py /path/to/DLC_CHECKOUT /path/to/output-rules \
  --nextdns-source /path/to/NEXTDNS_CHECKOUT
```

脚本从 Git 读取完整提交号。若使用通过固定提交 URL 取得的源码归档而非 Git checkout，额外提供：

```sh
--revision 5b6a77d14fb904a1255f02e2e1b2bcc36ed31f83 \
--nextdns-revision 4b73ad9798dc4f75842c9e21c1c45b04be524412
```

显式版本参数用于记录归档来源。完整构建应同时输出 `community-rules.json`、`COMMUNITY-LICENSE` 和 `NEXTDNS-LICENSE`。构建器在处理 DLC 和可选的 NextDNS 数据之后调用 `add_reviewed_endpoints()`，将精确主机名及 `betterdpi-reviewed` 来源写入规则库。若上游已有重叠归属，构建会停止，要求重新审核。省略 NextDNS 时仍会加入人工复核的端点。运行时只读取本地规则。
