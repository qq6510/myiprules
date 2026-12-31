# Mihomo IP-CIDR 合并规则集

面向 **Mihomo（Clash.Meta）** 内核的轻量化 IP-CIDR 规则自动聚合与转码工具。定时拉取多个活跃维护的海外常用服务 IP 段，经清洗校验、IANA 保留段过滤与无损 CIDR 聚合后，输出纯文本 `.txt` 与二进制 `.mrs` 规则集，降低路由器等低内存设备的规则加载与匹配开销。

## 输出产物（`output/`）

每次构建自动输出 **4 组共 8 个文件**：

| 组别 | 文本格式（`.txt`） | Mihomo 二进制（`.mrs`） | 说明 |
| :--- | :--- | :--- | :--- |
| **全量 IPv4** | `output/merged_ipv4.txt` | `output/merged_ipv4.mrs` | 全部 20 个源聚合后的 IPv4 网段 |
| **全量 IPv6** | `output/merged_ipv6.txt` | `output/merged_ipv6.mrs` | 全部 20 个源聚合后的 IPv6 网段 |
| **全量双栈** | `output/merged_all.txt` | `output/merged_all.mrs` | 全部 20 个源的 IPv4 + IPv6 合并规则集 |
| **精简核心** | `output/merged_core.txt` | `output/merged_core.mrs` | **仅 7 个核心源**的 IPv4 + IPv6 双栈合并规则集 |

## 上游规则源（共 20 个）

| 来源仓库 | 核心源（7 个，同时写入 `merged_core.*`） | 补充源（13 个，仅写入全量组） |
| :--- | :--- | :--- |
| `Loyalsoldier/geoip` | `google.txt`、`facebook.txt`、`telegram.txt` | — |
| `DustinWin/geoip` | `netflixip.list` | `telegramip.list` |
| `SukkaLab/ruleset.skk.moe` | `ai.txt`、`stream.txt`、`telegram.txt` | — |
| `ACL4SSR/ACL4SSR` | — | `ProxyLite.list`、`ProxyGFWlist.list`（仅提取 IP-CIDR） |
| `lord-alfred/ipranges` | — | `facebook`、`github`、`twitter`、`telegram`（v4+v6）；`openai`、`perplexity`（v4） |

> 刻意未收录通用 CDN 大段（Cloudflare、CloudFront、Fastly 等）与 Apple 服务段，减少直连站点及系统服务被误代理。

## 核心特性

* **无损网段聚合**：基于 Python 内置 `ipaddress.collapse_addresses()` 合并重叠及相邻网段，压缩规则体积且不吞并间隙地址。
* **完整 IANA 保留段拦截**：预聚合 15 条 IPv4 + 22 条 IPv6 保留/内网/特殊用途地址段，结合 IPv6 全球单播边界（`2000::/3`）与二分查找 $O(\log M)$ 精准判定，拦截私有地址、回环、CGNAT、Fake-IP（`198.18.0.0/15`）、TEST-NET、IPv4 映射 IPv6（`::ffff:0:0/96`）、`2001::/23` 保留段、NAT64、ULA、多播及异常超网（IPv4 短于 `/8`、IPv6 短于 `/16`）。
* **严格格式清洗**：兼容纯 CIDR 与 Clash `IP-CIDR` / `IP-CIDR6` 逗号格式，自动剥离 UTF-8 BOM 与注释、校验协议族一致性，跳过域名、`IP-ASN`、`SRC-IP-CIDR` 及 HTML 错误页响应。
* **高可用与低开销**：并发拉取所有规则源，单源失败仅打印警告跳过（仅在全量 20 个源均无有效网段时中止）；自动跳过 0 字节损坏 `.mrs` 产物。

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

  # 若仅需轻量核心服务（Google/Meta/Telegram/Netflix/AI/Stream），可改用：
  # merged_core_ip:
  #   type: http
  #   behavior: ipcidr
  #   format: mrs
  #   url: "[https://raw.githubusercontent.com/](https://raw.githubusercontent.com/)<你的用户名>/<你的仓库名>/main/output/merged_core.mrs"
  #   path: ./ruleset/merged_core.mrs
  #   interval: 86400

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
