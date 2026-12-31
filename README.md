# Mihomo IP-CIDR 合并规则集

面向 **Mihomo（Clash.Meta）** 内核的轻量化 IP-CIDR 规则自动聚合与转码工具。定时拉取多个活跃维护的海外服务 IP 段，经清洗校验与无损 CIDR 聚合后，输出纯文本 `.txt` 与二进制 `.mrs` 规则集，降低路由器等低内存设备的规则加载与匹配开销。

## 核心特性

* **精准收录，避免误伤**：聚焦 Google、GitHub、Telegram、Netflix、Facebook、Twitter/X、OpenAI、Perplexity 及海外 AI / 流媒体等明确归属服务的 IP 段；刻意排除通用 CDN 大段（Cloudflare、CloudFront、Fastly 等）与 Apple 服务段，减少直连站点被误代理。
* **无损网段聚合**：基于 Python 内置 `ipaddress.collapse_addresses()` 合并重叠及相邻网段，压缩条目数且不吞并任何间隙地址。
* **多层安全防护**：
  * 仅放行公网可路由单播网段，无条件拦截私有地址、回环、CGNAT、Fake-IP（`198.18.0.0/15`）、TEST-NET、IPv4 映射 IPv6（`::ffff:0:0/96`）、NAT64、ULA、链路本地、多播及异常超网（IPv4 短于 `/8`、IPv6 短于 `/16`）。
  * 严格解析 Clash 逗号规则，仅提取 `IP-CIDR` / `IP-CIDR6`，自动忽略 `SRC-IP-CIDR`、`IP-ASN` 与域名行。
  * 流式限流解析，拦截 HTML 错误页，限制单行最大 4 KB、单源最大 20 MB，防范上游异常拖垮内存。
* **失败熔断与原子更新**：区分必选源与可选源，内置最小条目数下限（IPv4 / IPv6）、IPv4 总地址量上限、短前缀来源溯源告警及 `.mrs` 非空校验；任一环节异常立即中止并保留旧产物，全部转码通过后才原子替换正式文件。

## 上游规则源（共 20 个）

| 来源仓库 | 收录内容 | 级别 |
| :--- | :--- | :--- |
| `DustinWin/geoip` | `netflixip.list`、`telegramip.list` | 必选 / 可选 |
| `Loyalsoldier/geoip` | `google.txt`、`telegram.txt`、`facebook.txt` | 必选 / 可选 |
| `SukkaLab/ruleset.skk.moe` | `Clash/ip/` 下 `ai.txt`、`stream.txt`、`telegram.txt` | 可选 |
| `ACL4SSR/ACL4SSR` | `ProxyLite.list`、`ProxyGFWlist.list`（仅提取其中的 IP-CIDR） | 可选 |
| `lord-alfred/ipranges` | `facebook`、`github`、`twitter`、`telegram`（IPv4 + IPv6）；`openai`、`perplexity`（IPv4） | 可选 |

## 输出产物（`output/`）

| 文本格式（`.txt`） | Mihomo 二进制格式（`.mrs`） | 说明 |
| :--- | :--- | :--- |
| `merged_ipv4.txt` | `merged_ipv4.mrs` | 仅包含聚合后的 IPv4 网段 |
| `merged_ipv6.txt` | `merged_ipv6.mrs` | 仅包含聚合后的 IPv6 网段 |
| `merged_all.txt` | `merged_all.mrs` | IPv4 + IPv6 合并双栈规则集（推荐） |

## 使用方法

### 1. Mihomo 配置引用示例

> 建议将所有域名类规则置于本规则集之前，并附加 `no-resolve` 避免触发多余的本地 DNS 解析。

```yaml
rule-providers:
  merged_proxy_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "[https://raw.githubusercontent.com/](https://raw.githubusercontent.com/)<你的用户名>/<你的仓库名>/main/output/merged_all.mrs"
    path: ./ruleset/merged_all.mrs
    interval: 86400

rules:
  # ... 域名规则放在此处 ...
  - RULE-SET,merged_proxy_ip,PROXY,no-resolve
```

### 2. 本地手动运行

环境要求：Python 3.8+、`requests`，以及当前目录或系统 `PATH` 中可用的 `mihomo` 可执行文件。

```bash
pip install requests
python convert.py
```

## 致谢

感谢 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 及上述所有开源规则维护项目。
