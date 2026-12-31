import bisect
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Sequence, Set, Tuple, Union

import requests
from requests.adapters import HTTPAdapter

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# ======================== 1. 基础配置 ========================

# 核心规则源（7 个）：参与全量合并，同时单独聚合输出 IPv4 + IPv6 双栈精简核心规则 (merged_core.*)
CORE_URLS: List[str] = [
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/google.txt",
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/facebook.txt",
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/telegram.txt",
    "https://github.com/DustinWin/geoip/releases/download/ips/netflixip.list",
    "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/refs/heads/master/Clash/ip/ai.txt",
    "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/refs/heads/master/Clash/ip/stream.txt",
    "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/refs/heads/master/Clash/ip/telegram.txt",
]

# 补充规则源（不含通用 CDN 大段与 Apple 服务段）
EXTRA_URLS: List[str] = [
    "https://github.com/DustinWin/geoip/releases/download/ips/telegramip.list",
    "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyLite.list",
    "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyGFWlist.list",
]

# lord-alfred/ipranges 服务与协议映射（openai / perplexity 仅提供 IPv4）
SERVICE_PROTOCOLS: Dict[str, Tuple[str, ...]] = {
    "facebook": ("ipv4", "ipv6"),
    "github": ("ipv4", "ipv6"),
    "twitter": ("ipv4", "ipv6"),
    "telegram": ("ipv4", "ipv6"),
    "openai": ("ipv4",),
    "perplexity": ("ipv4",),
}
BASE_URL = "https://raw.githubusercontent.com/lord-alfred/ipranges/main/{}/{}.txt"

# 输出配置（4 组共 8 个文件）
OUTPUT_DIR = "output"
OUTPUT_IPV4_TXT = "merged_ipv4.txt"  # 全量 IPv4
OUTPUT_IPV4_MRS = "merged_ipv4.mrs"  # 全量 IPv4 (Mihomo 二进制)
OUTPUT_IPV6_TXT = "merged_ipv6.txt"  # 全量 IPv6
OUTPUT_IPV6_MRS = "merged_ipv6.mrs"  # 全量 IPv6 (Mihomo 二进制)
OUTPUT_ALL_TXT = "merged_all.txt"    # 全量 IPv4 + IPv6 合并
OUTPUT_ALL_MRS = "merged_all.mrs"    # 全量 IPv4 + IPv6 合并 (Mihomo 二进制)
OUTPUT_CORE_TXT = "merged_core.txt"  # 精简核心 IPv4 + IPv6 合并（仅 7 个核心源）
OUTPUT_CORE_MRS = "merged_core.mrs"  # 精简核心 IPv4 + IPv6 合并 (Mihomo 二进制)

# 危险超网拦截阈值
MIN_IPV4_PREFIXLEN = 8
MIN_IPV6_PREFIXLEN = 16

# 完整 IANA 保留/内网/特殊用途地址黑名单（启动时预聚合为有序整型区间，O(log M) 精准重叠判定）
BLOCKED_IPV4_NETS: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),        # 本网络 / 未指定
    ipaddress.IPv4Network("10.0.0.0/8"),       # 私有网络
    ipaddress.IPv4Network("100.64.0.0/10"),    # 共享地址空间 (CGNAT)
    ipaddress.IPv4Network("127.0.0.0/8"),      # 回环地址
    ipaddress.IPv4Network("169.254.0.0/16"),   # 链路本地
    ipaddress.IPv4Network("172.16.0.0/12"),    # 私有网络
    ipaddress.IPv4Network("192.0.0.0/24"),     # IETF 协议保留
    ipaddress.IPv4Network("192.0.2.0/24"),     # 文档示例 (TEST-NET-1)
    ipaddress.IPv4Network("192.88.99.0/24"),   # 已废弃 6to4 中继任播
    ipaddress.IPv4Network("192.168.0.0/16"),   # 私有网络
    ipaddress.IPv4Network("198.18.0.0/15"),    # 基准测试 / Fake-IP
    ipaddress.IPv4Network("198.51.100.0/24"),  # 文档示例 (TEST-NET-2)
    ipaddress.IPv4Network("203.0.113.0/24"),   # 文档示例 (TEST-NET-3)
    ipaddress.IPv4Network("224.0.0.0/4"),      # 多播
    ipaddress.IPv4Network("240.0.0.0/4"),      # 未来保留及受限广播
)
BLOCKED_IPV6_NETS: Tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/96"),            # 未指定、回环及已废弃 IPv4 兼容地址
    ipaddress.IPv6Network("::ffff:0:0/96"),    # IPv4 映射 IPv6
    ipaddress.IPv6Network("::ffff:0:0:0/96"),  # IPv4 翻译 IPv6
    ipaddress.IPv6Network("64:ff9b::/96"),     # IPv4/IPv6 翻译 (NAT64)
    ipaddress.IPv6Network("64:ff9b:1::/48"),   # 本地用途 IPv4/IPv6 翻译
    ipaddress.IPv6Network("100::/64"),         # 丢弃专用
    ipaddress.IPv6Network("2001::/23"),        # IETF 协议保留（覆盖 2001:1::/32、2001:5::/32 等）
    ipaddress.IPv6Network("2001::/32"),        # Teredo
    ipaddress.IPv6Network("2001:2::/48"),      # 基准测试
    ipaddress.IPv6Network("2001:3::/32"),      # AMT
    ipaddress.IPv6Network("2001:4:112::/48"),  # AS112-v6
    ipaddress.IPv6Network("2001:10::/28"),     # ORCHID (已废弃)
    ipaddress.IPv6Network("2001:20::/28"),     # ORCHIDv2
    ipaddress.IPv6Network("2001:30::/28"),     # Drone Remote ID
    ipaddress.IPv6Network("2001:db8::/32"),    # 文档示例
    ipaddress.IPv6Network("2002::/16"),        # 6to4
    ipaddress.IPv6Network("3fff::/20"),        # 文档示例
    ipaddress.IPv6Network("5f00::/16"),        # SRv6 SID 保留段
    ipaddress.IPv6Network("fc00::/7"),         # 唯一本地地址 (ULA)
    ipaddress.IPv6Network("fe80::/10"),        # 链路本地
    ipaddress.IPv6Network("fec0::/10"),        # 站点本地 (已废弃)
    ipaddress.IPv6Network("ff00::/8"),         # 多播
)


def _build_range_index(nets: Sequence[IPNetwork]) -> Tuple[Tuple[int, ...], Tuple[int, ...]]:
    """预聚合黑名单网段并展开为有序整型起止区间，避免逐条 overlaps 线性扫描"""
    collapsed = list(ipaddress.collapse_addresses(nets))
    starts = tuple(int(n.network_address) for n in collapsed)
    ends = tuple(int(n.broadcast_address) for n in collapsed)
    return starts, ends


V4_BLOCKED_STARTS, V4_BLOCKED_ENDS = _build_range_index(BLOCKED_IPV4_NETS)
V6_BLOCKED_STARTS, V6_BLOCKED_ENDS = _build_range_index(BLOCKED_IPV6_NETS)

# IANA IPv6 全球单播地址空间边界 (2000::/3)，边界外均为未分配/保留/本地/多播段
_V6_GUA = ipaddress.IPv6Network("2000::/3")
V6_GUA_START = int(_V6_GUA.network_address)
V6_GUA_END = int(_V6_GUA.broadcast_address)

RE_FAST_IP = re.compile(r"^[0-9a-fA-F.:/]+$")
ALLOWED_RULE_PREFIXES = frozenset({"IP-CIDR", "IP-CIDR6"})

thread_local = threading.local()


# ======================== 2. 工具函数 ========================

def get_thread_session() -> requests.Session:
    """获取线程独立的 Session"""
    if not hasattr(thread_local, "session"):
        session = requests.Session()
        session.headers.update({
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            )
        })
        adapter = HTTPAdapter(pool_connections=4, pool_maxsize=4, max_retries=2)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        thread_local.session = session
    return thread_local.session


def check_mihomo() -> str:
    """定位 mihomo 内核（优先当前目录，权限不足时自动降级到系统 PATH）"""
    exec_name = "mihomo.exe" if sys.platform == "win32" else "mihomo"
    local_path = os.path.join(os.getcwd(), exec_name)

    if os.path.isfile(local_path):
        if sys.platform == "win32" or os.access(local_path, os.X_OK):
            return local_path
        try:
            os.chmod(local_path, 0o755)
            return local_path
        except OSError as e:
            print(f"警告：无法为 {local_path} 添加执行权限 ({e})，尝试回退系统 PATH...")

    path_bin = shutil.which(exec_name) or shutil.which("mihomo")
    if path_bin:
        return path_bin

    print(f"致命错误：未在当前目录或系统 PATH 中找到可执行文件 {exec_name}")
    sys.exit(1)


def _overlaps_blocked(start: int, end: int, starts: Tuple[int, ...], ends: Tuple[int, ...]) -> bool:
    """基于有序不相交区间的二分重叠判定 O(log M)"""
    idx = bisect.bisect_right(starts, end) - 1
    return idx >= 0 and ends[idx] >= start


def is_safe_public_network(net: IPNetwork) -> bool:
    """仅放行公网可路由单播网段，通过二分查找校验完整 IANA 保留段黑名单"""
    prefixlen = net.prefixlen
    start = int(net.network_address)

    if net.version == 4:
        if prefixlen < MIN_IPV4_PREFIXLEN:
            return False
        end = start + (1 << (32 - prefixlen)) - 1
        return not _overlaps_blocked(start, end, V4_BLOCKED_STARTS, V4_BLOCKED_ENDS)

    if prefixlen < MIN_IPV6_PREFIXLEN:
        return False
    end = start + (1 << (128 - prefixlen)) - 1
    if start < V6_GUA_START or end > V6_GUA_END:
        return False
    return not _overlaps_blocked(start, end, V6_BLOCKED_STARTS, V6_BLOCKED_ENDS)


def clean_and_validate_ip(line: str) -> Optional[IPNetwork]:
    """清洗并解析单行 IP/CIDR（支持纯 CIDR 与 Clash IP-CIDR/IP-CIDR6 逗号格式）"""
    # 快速跳过纯注释行与空行
    stripped = line.lstrip(" \t\ufeff")
    if not stripped or stripped[0] in ("#", ";") or stripped.startswith("//"):
        return None

    # 仅在行内包含注释符时截断尾部注释
    if "#" in stripped or ";" in stripped or "//" in stripped:
        for comment_symbol in ("#", ";", "//"):
            pos = stripped.find(comment_symbol)
            if pos != -1:
                stripped = stripped[:pos]
                if not stripped:
                    return None

    clean_line = stripped.strip(" \t\r\n-+*'\"\ufeff")
    if not clean_line:
        return None

    expected_version: Optional[int] = None
    if "," in clean_line:
        parts = [p.strip(" \t\r\n'\"\ufeff") for p in clean_line.split(",")]
        rule_type = parts[0].upper()
        if len(parts) < 2 or rule_type not in ALLOWED_RULE_PREFIXES:
            return None
        expected_version = 6 if rule_type == "IP-CIDR6" else 4
        candidate = parts[1]
    else:
        candidate = clean_line

    if not candidate or not RE_FAST_IP.match(candidate):
        return None

    try:
        if ":" in candidate:
            if expected_version == 4:
                return None
            net: IPNetwork = ipaddress.IPv6Network(candidate, strict=False)
        else:
            if expected_version == 6:
                return None
            net = ipaddress.IPv4Network(candidate, strict=False)
    except ValueError:
        return None

    return net if is_safe_public_network(net) else None


# ======================== 3. 拉取解析与转码 ========================

def fetch_and_parse_worker(
    url: str,
) -> Tuple[str, Set[ipaddress.IPv4Network], Set[ipaddress.IPv6Network], Optional[Exception]]:
    """工作线程：下载并解析单个规则源（固定 UTF-8 解码，跳过 chardet 探测与 HTML 错误页）"""
    session = get_thread_session()
    v4_set: Set[ipaddress.IPv4Network] = set()
    v6_set: Set[ipaddress.IPv6Network] = set()
    try:
        with session.get(url, timeout=(10, 15)) as resp:
            resp.raise_for_status()
            content_type = resp.headers.get("Content-Type", "").lower()
            if "html" in content_type:
                raise ValueError(f"非规则文本响应 (Content-Type: {content_type})")
            text = resp.content.decode("utf-8", errors="ignore")

        for line in text.splitlines():
            net = clean_and_validate_ip(line)
            if net is not None:
                if net.version == 4:
                    v4_set.add(net)
                else:
                    v6_set.add(net)

        return url, v4_set, v6_set, None
    except Exception as e:
        return url, v4_set, v6_set, e


def fetch_and_categorize(
    core_urls: Set[str],
    all_urls: Set[str],
) -> Tuple[
    Set[ipaddress.IPv4Network],
    Set[ipaddress.IPv6Network],
    Set[ipaddress.IPv4Network],
    Set[ipaddress.IPv6Network],
]:
    """并发拉取所有规则源，单源失败仅警告跳过，并分别归集全量与核心网段"""
    ipv4_nets: Set[ipaddress.IPv4Network] = set()
    ipv6_nets: Set[ipaddress.IPv6Network] = set()
    core_v4_nets: Set[ipaddress.IPv4Network] = set()
    core_v6_nets: Set[ipaddress.IPv6Network] = set()

    if not all_urls:
        return ipv4_nets, ipv6_nets, core_v4_nets, core_v6_nets

    print(f">>> 开始并发拉取并解析 {len(all_urls)} 个规则源（其中核心源 {len(core_urls)} 个）...")

    max_workers = min(len(all_urls), 10)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(fetch_and_parse_worker, url) for url in all_urls]

        for future in as_completed(futures):
            url, v4_set, v6_set, error = future.result()
            url_parts = url.rstrip("/").split("/")
            label = f"{url_parts[-2]}/{url_parts[-1]}" if len(url_parts) >= 2 else url_parts[-1]

            if error:
                print(f"    - 警告: [{label}] 下载/解析失败: {error}")
                continue

            v4_before = len(ipv4_nets)
            v6_before = len(ipv6_nets)
            ipv4_nets.update(v4_set)
            ipv6_nets.update(v6_set)

            is_core = url in core_urls
            if is_core:
                core_v4_nets.update(v4_set)
                core_v6_nets.update(v6_set)

            tag = "核心" if is_core else "补充"
            print(
                f"    - [{tag}] [{label}] 解析完成 | "
                f"IPv4={len(v4_set)}(+{len(ipv4_nets) - v4_before}), "
                f"IPv6={len(v6_set)}(+{len(ipv6_nets) - v6_before})"
            )

    return ipv4_nets, ipv6_nets, core_v4_nets, core_v6_nets


def save_and_convert_single_task(task_args: Tuple[List[str], str, str, str]) -> Tuple[bool, str]:
    """写入 TXT 并调用 Mihomo 转换为 MRS，返回 (是否成功, 日志行) 避免并发打印串行"""
    lines, txt_file, mrs_file, mihomo_bin = task_args
    if not lines:
        return True, f"    - 警告：[{txt_file}] 无有效数据，跳过生成。"

    txt_path = os.path.join(OUTPUT_DIR, txt_file)
    mrs_path = os.path.join(OUTPUT_DIR, mrs_file)

    try:
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

        result = subprocess.run(
            [mihomo_bin, "convert-ruleset", "ipcidr", "text", txt_path, mrs_path],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        if result.returncode == 0 and os.path.isfile(mrs_path) and os.path.getsize(mrs_path) > 0:
            msg = (
                f"    - [OK] {txt_file} ({os.path.getsize(txt_path)/1024:.1f} KB) "
                f"-> {mrs_file} ({os.path.getsize(mrs_path)/1024:.1f} KB)"
            )
            return True, msg

        # 清理转换失败产生的 0 字节损坏产物
        if os.path.isfile(mrs_path) and os.path.getsize(mrs_path) == 0:
            try:
                os.remove(mrs_path)
            except OSError:
                pass

        details = "\n".join(
            part for part in (result.stdout.strip(), result.stderr.strip()) if part
        )
        return False, f"!!! [{mrs_file}] 转换失败 (Exit Code {result.returncode}) !!!\n{details}"
    except Exception as e:
        return False, f"!!! 运行 [{mrs_file}] 异常: {e}"


# ======================== 4. 主流程 ========================

def main() -> int:
    mihomo_bin = check_mihomo()

    core_urls: Set[str] = set(CORE_URLS)
    all_urls: Set[str] = set(CORE_URLS) | set(EXTRA_URLS)
    for svc, protocols in SERVICE_PROTOCOLS.items():
        for proto in protocols:
            all_urls.add(BASE_URL.format(svc, proto))

    ipv4_nets, ipv6_nets, core_v4_nets, core_v6_nets = fetch_and_categorize(core_urls, all_urls)

    if not ipv4_nets and not ipv6_nets:
        print("\n致命错误：所有规则源均未获取到有效网段，中止生成。")
        return 1

    print("\n>>> 正在进行 CIDR 聚合精简...")
    lines_v4 = [str(net) for net in ipaddress.collapse_addresses(ipv4_nets)]
    lines_v6 = [str(net) for net in ipaddress.collapse_addresses(ipv6_nets)]
    lines_all = lines_v4 + lines_v6

    # 精简核心组：仅 7 个核心源的 IPv4 与 IPv6 分别聚合后合并为双栈列表
    core_lines_v4 = [str(net) for net in ipaddress.collapse_addresses(core_v4_nets)]
    core_lines_v6 = [str(net) for net in ipaddress.collapse_addresses(core_v6_nets)]
    lines_core = core_lines_v4 + core_lines_v6

    print(f"    全量 IPv4: {len(ipv4_nets)} -> {len(lines_v4)} 条 | IPv6: {len(ipv6_nets)} -> {len(lines_v6)} 条")
    print(f"    精简核心 (IPv4+IPv6): IPv4 {len(core_lines_v4)} 条 + IPv6 {len(core_lines_v6)} 条 = {len(lines_core)} 条")

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    print("\n>>> 并行生成 4 组 TXT 与二进制 MRS 产物...")
    tasks = [
        (lines_v4, OUTPUT_IPV4_TXT, OUTPUT_IPV4_MRS, mihomo_bin),
        (lines_v6, OUTPUT_IPV6_TXT, OUTPUT_IPV6_MRS, mihomo_bin),
        (lines_all, OUTPUT_ALL_TXT, OUTPUT_ALL_MRS, mihomo_bin),
        (lines_core, OUTPUT_CORE_TXT, OUTPUT_CORE_MRS, mihomo_bin),
    ]

    all_ok = True
    with ThreadPoolExecutor(max_workers=len(tasks)) as executor:
        for ok, msg in executor.map(save_and_convert_single_task, tasks):
            print(msg)
            if not ok:
                all_ok = False

    if not all_ok:
        print("\n>>> 部分产物转码失败，请检查上方日志！")
        return 1

    print("\n>>> 全部作业处理完成！")
    return 0


if __name__ == "__main__":
    sys.exit(main())
