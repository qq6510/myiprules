import ipaddress
import os
import re
import shutil
import subprocess
import sys
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Iterator, List, Optional, Sequence, Set, Tuple, Type, TypeVar, Union

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# 类型别名（兼容 Python 3.8+，避免依赖标准库私有类 ipaddress._BaseNetwork）
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
NetT = TypeVar("NetT", ipaddress.IPv4Network, ipaddress.IPv6Network)

# ======================== 1. 基础配置 ========================

# 必选规则源：任一拉取失败、返回 HTML 或解析出 0 条有效网段均中止构建，防止覆盖旧产物
REQUIRED_URLS: List[str] = [
    "https://github.com/DustinWin/geoip/releases/download/ips/netflixip.list",
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/google.txt",
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/telegram.txt",
]

# 可选独立规则源（不含通用 CDN 大段与 Apple 服务段；已剔除失效的 QuixoticHeart 链接）
OPTIONAL_URLS: List[str] = [
    "https://github.com/DustinWin/geoip/releases/download/ips/telegramip.list",
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/facebook.txt",
    "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/refs/heads/master/Clash/ip/ai.txt",
    "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/refs/heads/master/Clash/ip/stream.txt",
    "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/refs/heads/master/Clash/ip/telegram.txt",
    "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyLite.list",
    "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyGFWlist.list",
]

# lord-alfred/ipranges 服务与实际存在的协议映射（openai / perplexity 仅提供 IPv4）
SERVICE_PROTOCOLS: Dict[str, Tuple[str, ...]] = {
    "facebook": ("ipv4", "ipv6"),
    "github": ("ipv4", "ipv6"),
    "twitter": ("ipv4", "ipv6"),
    "telegram": ("ipv4", "ipv6"),
    "openai": ("ipv4",),
    "perplexity": ("ipv4",),
}
BASE_URL = "https://raw.githubusercontent.com/lord-alfred/ipranges/main/{}/{}.txt"

# 安全与容错阈值
MAX_OPTIONAL_FAILURES = 2               # 允许失败的可选源最大数量，超过则中止构建
MIN_IPV4_COUNT = 500                    # 聚合后 IPv4 最小条目数校验，防止上游空文件清空规则
MIN_IPV6_COUNT = 200                    # 聚合后 IPv6 最小条目数校验，防止 IPv6 静默变空导致产物不一致
MAX_IPV4_TOTAL_ADDRESSES = 200_000_000  # 聚合后 IPv4 总地址数上限（约占 IPv4 空间的 4.66%）
IPV4_TOTAL_SPACE = 1 << 32              # IPv4 总地址空间（4,294,967,296）
MAX_RESPONSE_BYTES = 20 * 1024 * 1024   # 单规则源最大允许体积：20 MB
MAX_LINE_BYTES = 4 * 1024               # 单行最大允许字节数：4 KB（防止无换行超大单行撑爆内存）
STREAM_CHUNK_SIZE = 64 * 1024           # 流式读取分块大小：64 KB
REQUEST_TIMEOUT = (10, 20)              # (连接超时, 读取超时) 秒
MIHOMO_TIMEOUT = 60                     # Mihomo 转码超时秒数

# 危险超网硬拦截阈值（防止 0.0.0.0/0、::/0 等默认路由投毒）
MIN_IPV4_PREFIXLEN = 8
MIN_IPV6_PREFIXLEN = 16

# 短前缀网段告警阈值（不阻断构建，在日志中输出网段及来源供审计）
WARN_IPV4_PREFIXLEN = 16
WARN_IPV6_PREFIXLEN = 32
MAX_WARN_ITEMS = 50

# 完整保留/内网/特殊用途地址黑名单（无条件执行 overlaps 校验）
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
    ipaddress.IPv4Network("240.0.0.0/4"),      # 未来保留及受限广播 (255.255.255.255/32)
)
BLOCKED_IPV6_NETS: Tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/96"),            # 未指定、回环及已废弃 IPv4 兼容地址
    ipaddress.IPv6Network("::ffff:0:0/96"),    # IPv4 映射 IPv6
    ipaddress.IPv6Network("::ffff:0:0:0/96"),  # IPv4 翻译 IPv6
    ipaddress.IPv6Network("64:ff9b::/96"),     # IPv4/IPv6 翻译 (NAT64)
    ipaddress.IPv6Network("64:ff9b:1::/48"),   # 本地用途 IPv4/IPv6 翻译
    ipaddress.IPv6Network("100::/64"),         # 丢弃专用
    ipaddress.IPv6Network("2001::/32"),        # Teredo
    ipaddress.IPv6Network("2001:2::/48"),      # 基准测试
    ipaddress.IPv6Network("2001:3::/32"),      # AMT
    ipaddress.IPv6Network("2001:4:112::/48"),  # AS112-v6
    ipaddress.IPv6Network("2001:10::/28"),     # ORCHID (已废弃)
    ipaddress.IPv6Network("2001:20::/28"),     # ORCHIDv2
    ipaddress.IPv6Network("2001:30::/28"),     # Drone Remote ID
    ipaddress.IPv6Network("2001:db8::/32"),    # 文档示例
    ipaddress.IPv6Network("2002::/16"),        # 6to4
    ipaddress.IPv6Network("3fff::/20"),        # 文档示例（兼容旧版 Python）
    ipaddress.IPv6Network("5f00::/16"),        # SRv6 SID 保留段（兼容旧版 Python）
    ipaddress.IPv6Network("fc00::/7"),         # 唯一本地地址 (ULA)
    ipaddress.IPv6Network("fe80::/10"),        # 链路本地
    ipaddress.IPv6Network("fec0::/10"),        # 站点本地 (已废弃)
    ipaddress.IPv6Network("ff00::/8"),         # 多播
)

# 输出路径配置
OUTPUT_DIR = "output"
OUTPUT_IPV4_TXT = "merged_ipv4.txt"
OUTPUT_IPV4_MRS = "merged_ipv4.mrs"
OUTPUT_IPV6_TXT = "merged_ipv6.txt"
OUTPUT_IPV6_MRS = "merged_ipv6.mrs"
OUTPUT_ALL_TXT = "merged_all.txt"
OUTPUT_ALL_MRS = "merged_all.mrs"

# 预编译正则：快速匹配合法 IP/CIDR 字符
RE_FAST_IP = re.compile(r"^[0-9a-fA-F.:/]+$")

# 允许提取的 Clash 逗号规则前缀（排除 SRC-IP-CIDR / IP-ASN 等非目标规则）
ALLOWED_RULE_PREFIXES = frozenset({"IP-CIDR", "IP-CIDR6"})


# ======================== 2. 线程 Session 管理 ========================

_thread_local = threading.local()
_sessions_lock = threading.Lock()
_created_sessions: List[requests.Session] = []


def get_thread_session() -> requests.Session:
    """获取线程独立的 Session，配置指数退避重试（不遵循超长 Retry-After）与适度连接池"""
    if not hasattr(_thread_local, "session"):
        session = requests.Session()
        session.headers.update({
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            )
        })
        retry_strategy = Retry(
            total=3,
            backoff_factor=1.0,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset(["GET"]),
            respect_retry_after_header=False,
            raise_on_status=False,
        )
        # 单线程串行请求，连接池大小设为 2 即可，避免多余句柄开销
        adapter = HTTPAdapter(pool_connections=2, pool_maxsize=2, max_retries=retry_strategy)
        session.mount("https://", adapter)
        session.mount("http://", adapter)

        _thread_local.session = session
        with _sessions_lock:
            _created_sessions.append(session)
    return _thread_local.session


def close_all_sessions() -> None:
    """统一关闭所有已创建的 Session，释放底层连接池"""
    with _sessions_lock:
        for session in _created_sessions:
            try:
                session.close()
            except Exception:
                pass
        _created_sessions.clear()


# ======================== 3. 内核检查、IP 校验与短前缀告警 ========================

def check_mihomo() -> str:
    """检查并定位 mihomo 可执行文件（优先当前目录，其次系统 PATH）"""
    exec_name = "mihomo.exe" if sys.platform == "win32" else "mihomo"
    local_path = os.path.join(os.getcwd(), exec_name)

    if os.path.isfile(local_path):
        if sys.platform != "win32" and not os.access(local_path, os.X_OK):
            try:
                os.chmod(local_path, 0o755)
            except OSError as e:
                print(f"致命错误：无法为 {local_path} 添加执行权限: {e}")
                sys.exit(1)
        return local_path

    path_bin = shutil.which(exec_name) or shutil.which("mihomo")
    if path_bin:
        return path_bin

    print(f"致命错误：未在当前目录或系统 PATH 中找到可执行文件 {exec_name}")
    sys.exit(1)


def is_safe_public_network(net: IPNetwork) -> bool:
    """
    安全校验：仅放行公网可路由单播网段。
    对完整保留段黑名单无条件执行 overlaps 校验，堵住 ::ffff: 长前缀与包含保留段的超网盲区。
    """
    if (
        not net.is_global
        or net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_multicast
        or net.is_reserved
        or net.is_unspecified
    ):
        return False

    if isinstance(net, ipaddress.IPv4Network):
        if net.prefixlen < MIN_IPV4_PREFIXLEN:
            return False
        if any(net.overlaps(blocked) for blocked in BLOCKED_IPV4_NETS):
            return False
    else:
        if net.prefixlen < MIN_IPV6_PREFIXLEN:
            return False
        if any(net.overlaps(blocked) for blocked in BLOCKED_IPV6_NETS):
            return False

    return True


def clean_and_validate_ip(line: str) -> Tuple[Optional[IPNetwork], bool, bool]:
    """
    清洗并解析单行 IP/CIDR
    返回值: (安全公网网段或 None, 是否命中危险/保留网段被拦截, 是否因 strict=False 清除了非零主机位)
    """
    # 存在注释符号时截断注释
    if "#" in line or ";" in line or "//" in line:
        for comment_symbol in ("#", ";", "//"):
            pos = line.find(comment_symbol)
            if pos != -1:
                line = line[:pos]

    clean_line = line.strip(" \t\r\n-+*'\"")
    if not clean_line:
        return None, False, False

    # 严格解析 Clash 逗号规则格式，仅接收 IP-CIDR / IP-CIDR6
    if "," in clean_line:
        parts = [p.strip(" \t\r\n'\"") for p in clean_line.split(",")]
        if len(parts) < 2 or parts[0].upper() not in ALLOWED_RULE_PREFIXES:
            return None, False, False
        candidate = parts[1]
    else:
        candidate = clean_line

    if not candidate or not RE_FAST_IP.match(candidate):
        return None, False, False

    try:
        if ":" in candidate:
            net: IPNetwork = ipaddress.IPv6Network(candidate, strict=False)
            addr_cls: Union[Type[ipaddress.IPv4Address], Type[ipaddress.IPv6Address]] = ipaddress.IPv6Address
        else:
            net = ipaddress.IPv4Network(candidate, strict=False)
            addr_cls = ipaddress.IPv4Address
    except ValueError:
        return None, False, False

    if not is_safe_public_network(net):
        return None, True, False

    host_bits_cleared = False
    if "/" in candidate:
        ip_part = candidate.split("/", 1)[0]
        try:
            host_bits_cleared = addr_cls(ip_part) != net.network_address
        except ValueError:
            host_bits_cleared = False

    return net, False, host_bits_cleared


def log_short_prefix_warnings(
    proto_label: str,
    collapsed_nets: Sequence[NetT],
    sources_map: Dict[NetT, Set[str]],
    warn_prefixlen: int,
) -> None:
    """输出聚合后前缀短于阈值的网段及其来源（区分原始直接引入与相邻聚合生成）"""
    short_nets = sorted(
        (net for net in collapsed_nets if net.prefixlen < warn_prefixlen),
        key=lambda n: (n.prefixlen, int(n.network_address)),
    )
    if not short_nets:
        return

    truncate_note = f"（仅展示前 {MAX_WARN_ITEMS} 条）" if len(short_nets) > MAX_WARN_ITEMS else ""
    print(f"    [告警] 检测到 {len(short_nets)} 条前缀短于 /{warn_prefixlen} 的 {proto_label} 聚合网段{truncate_note}:")

    all_raw_nets = list(sources_map.keys())
    for cnet in short_nets[:MAX_WARN_ITEMS]:
        direct_sources = sources_map.get(cnet)
        if direct_sources:
            origin = f"直接来源: {', '.join(sorted(direct_sources))}"
        else:
            contributors: Set[str] = set()
            for rnet in all_raw_nets:
                if rnet.subnet_of(cnet):
                    contributors.update(sources_map[rnet])
            src_str = ", ".join(sorted(contributors)) if contributors else "未知"
            origin = f"聚合生成，来源: {src_str}"

        size_info = (
            f"{cnet.num_addresses:,} IP"
            if isinstance(cnet, ipaddress.IPv4Network)
            else f"/{cnet.prefixlen}"
        )
        print(f"        - {cnet} ({size_info}) | {origin}")


# ======================== 4. 并发下载与安全流式解析 ========================

def format_url_label(url: str) -> str:
    """生成可读来源标签，GitHub 链接额外保留 owner 以区分同名规则文件"""
    url_parts = url.rstrip("/").split("/")
    if len(url_parts) >= 5 and url_parts[2] in ("github.com", "raw.githubusercontent.com"):
        return f"{url_parts[3]}/{url_parts[-2]}/{url_parts[-1]}"
    return f"{url_parts[-2]}/{url_parts[-1]}" if len(url_parts) >= 2 else url_parts[-1]


def iter_safe_lines(
    resp: requests.Response,
    max_total_bytes: int = MAX_RESPONSE_BYTES,
    max_line_bytes: int = MAX_LINE_BYTES,
    chunk_size: int = STREAM_CHUNK_SIZE,
) -> Iterator[bytes]:
    """
    基于 iter_content 的安全按行流式读取器：
    1. 严格限制总响应体积，读取到分块立即校验
    2. 严格限制单行长度，防止无换行符的超大单行响应撑爆内存
    """
    total_bytes = 0
    buf = bytearray()

    for chunk in resp.iter_content(chunk_size=chunk_size):
        if not chunk:
            continue

        total_bytes += len(chunk)
        if total_bytes > max_total_bytes:
            raise ValueError(f"响应流体积超过上限 ({max_total_bytes // (1024 * 1024)} MB)")

        start = 0
        chunk_len = len(chunk)
        while start < chunk_len:
            nl_pos = chunk.find(b"\n", start)
            if nl_pos == -1:
                remain = chunk_len - start
                if len(buf) + remain > max_line_bytes:
                    raise ValueError(f"单行长度超过上限 ({max_line_bytes} B)，疑似异常或非规则文本")
                buf.extend(chunk[start:])
                break

            seg_len = nl_pos - start
            if len(buf) + seg_len > max_line_bytes:
                raise ValueError(f"单行长度超过上限 ({max_line_bytes} B)，疑似异常或非规则文本")

            if buf:
                buf.extend(chunk[start:nl_pos])
                line = bytes(buf).rstrip(b"\r")
                buf.clear()
            else:
                line = chunk[start:nl_pos].rstrip(b"\r")

            yield line
            start = nl_pos + 1

    if buf:
        yield bytes(buf).rstrip(b"\r")


def fetch_and_parse_worker(
    url: str,
) -> Tuple[str, Set[ipaddress.IPv4Network], Set[ipaddress.IPv6Network], int, int, Optional[Exception]]:
    """工作线程：执行流式 HTTP 下载与逐行解析，拦截 HTML 错误页与超大响应"""
    session = get_thread_session()
    v4_set: Set[ipaddress.IPv4Network] = set()
    v6_set: Set[ipaddress.IPv6Network] = set()
    rejected_count = 0
    host_bits_count = 0

    try:
        with session.get(url, timeout=REQUEST_TIMEOUT, stream=True) as resp:
            resp.raise_for_status()

            # 拦截返回 HTML 错误页或人机验证页的 200 响应
            content_type = resp.headers.get("Content-Type", "").lower()
            if "text/html" in content_type or "application/xhtml" in content_type:
                raise ValueError(f"响应 Content-Type 为 HTML ({content_type})，疑似错误页或拦截页")

            # 预检 Content-Length，提前拦截超大文件
            content_length = resp.headers.get("Content-Length")
            if content_length:
                try:
                    parsed_length = int(content_length)
                except ValueError:
                    parsed_length = 0
                if parsed_length > MAX_RESPONSE_BYTES:
                    raise ValueError(
                        f"Content-Length ({parsed_length} B) 超过上限 ({MAX_RESPONSE_BYTES} B)"
                    )

            for raw_line in iter_safe_lines(resp):
                if not raw_line:
                    continue

                line = raw_line.decode("utf-8", errors="ignore")
                net, was_rejected, host_bits_cleared = clean_and_validate_ip(line)
                if was_rejected:
                    rejected_count += 1
                    continue
                if net is not None:
                    if host_bits_cleared:
                        host_bits_count += 1
                    if net.version == 4:
                        v4_set.add(net)
                    else:
                        v6_set.add(net)

        return url, v4_set, v6_set, rejected_count, host_bits_count, None
    except Exception as e:
        return url, v4_set, v6_set, rejected_count, host_bits_count, e


def fetch_and_categorize(
    required_urls: Set[str],
    optional_urls: Set[str],
) -> Tuple[Dict[ipaddress.IPv4Network, Set[str]], Dict[ipaddress.IPv6Network, Set[str]]]:
    """并发 I/O 拉取并流式解析所有规则源，记录网段来源并按必选/可选策略执行失败熔断"""
    all_urls = required_urls | optional_urls
    if not all_urls:
        raise RuntimeError("未配置任何有效的规则源 URL。")

    ipv4_sources: Dict[ipaddress.IPv4Network, Set[str]] = defaultdict(set)
    ipv6_sources: Dict[ipaddress.IPv6Network, Set[str]] = defaultdict(set)

    required_failures: List[str] = []
    optional_failures: List[str] = []

    print(
        f">>> 开始并发拉取并流式解析 {len(all_urls)} 个规则源 "
        f"(必选: {len(required_urls)}, 可选: {len(optional_urls)})..."
    )

    max_workers = min(len(all_urls), 10)
    try:
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [executor.submit(fetch_and_parse_worker, url) for url in all_urls]

            for future in as_completed(futures):
                url, v4_set, v6_set, rejected_count, host_bits_count, error = future.result()
                label = format_url_label(url)
                is_required = url in required_urls

                if error:
                    tag = "必选" if is_required else "可选"
                    print(f"    - [失败/{tag}] [{label}] 下载/解析失败: {error}")
                    if is_required:
                        required_failures.append(label)
                    else:
                        optional_failures.append(label)
                    continue

                # 必选源解析结果为空（例如上游返回 200 空文件或非预期内容）视为失败
                if is_required and not v4_set and not v6_set:
                    print(f"    - [失败/必选] [{label}] 未解析出任何有效公网网段（疑似空文件或格式变更）")
                    required_failures.append(label)
                    continue

                v4_before = len(ipv4_sources)
                v6_before = len(ipv6_sources)

                for net in v4_set:
                    ipv4_sources[net].add(label)
                for net in v6_set:
                    ipv6_sources[net].add(label)

                v4_added = len(ipv4_sources) - v4_before
                v6_added = len(ipv6_sources) - v6_before
                notes: List[str] = []
                if not v4_set and not v6_set:
                    notes.append("无有效网段")
                if rejected_count:
                    notes.append(f"已拦截危险/保留网段={rejected_count} 条")
                if host_bits_count:
                    notes.append(f"已规范化非零主机位={host_bits_count} 条")
                extra = f", {', '.join(notes)}" if notes else ""
                print(
                    f"    - [{label}] 解析完成，新增有效唯一网段: "
                    f"IPv4={v4_added} 个, IPv6={v6_added} 个{extra}"
                )
    finally:
        close_all_sessions()

    if required_failures:
        raise RuntimeError(f"必选规则源拉取失败 ({', '.join(required_failures)})，中止构建以防覆盖旧产物。")

    if len(optional_failures) > MAX_OPTIONAL_FAILURES:
        raise RuntimeError(
            f"可选规则源失败数量 ({len(optional_failures)}) 超过上限 ({MAX_OPTIONAL_FAILURES}): "
            f"{', '.join(optional_failures)}"
        )

    return dict(ipv4_sources), dict(ipv6_sources)


# ======================== 5. 原子写盘与 Mihomo 转码 ========================

def stage_and_convert_single_task(
    task_args: Tuple[List[str], str, str, str],
) -> Tuple[bool, List[Tuple[str, str]]]:
    """
    先写入临时文件并调用 Mihomo 转换为临时 MRS，不直接覆盖正式产物。
    返回: (是否成功, [(临时文件路径, 正式文件路径), ...])
    """
    lines, txt_file, mrs_file, mihomo_bin = task_args
    if not lines:
        print(f"!!! [{txt_file}] 无有效数据，拒绝跳过以防产物版本不一致 !!!")
        return False, []

    txt_final = os.path.join(OUTPUT_DIR, txt_file)
    mrs_final = os.path.join(OUTPUT_DIR, mrs_file)
    txt_tmp = os.path.join(OUTPUT_DIR, f".tmp.{txt_file}")
    mrs_tmp = os.path.join(OUTPUT_DIR, f".tmp.{mrs_file}")
    staged_pairs = [(txt_tmp, txt_final), (mrs_tmp, mrs_final)]

    try:
        with open(txt_tmp, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

        result = subprocess.run(
            [mihomo_bin, "convert-ruleset", "ipcidr", "text", txt_tmp, mrs_tmp],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=MIHOMO_TIMEOUT,
        )
        if result.returncode == 0 and os.path.isfile(mrs_tmp) and os.path.getsize(mrs_tmp) > 0:
            txt_kb = os.path.getsize(txt_tmp) / 1024
            mrs_kb = os.path.getsize(mrs_tmp) / 1024
            print(f"    - [OK] {txt_file} ({txt_kb:.1f} KB) -> {mrs_file} ({mrs_kb:.1f} KB)")
            return True, staged_pairs

        details = "\n".join(
            part for part in (result.stdout.strip(), result.stderr.strip()) if part
        )
        extra = "（生成的 MRS 文件缺失或为 0 字节）" if result.returncode == 0 else ""
        print(f"!!! [{mrs_file}] 转换失败 (Exit Code {result.returncode}){extra} !!!\n{details}")
        return False, staged_pairs
    except Exception as e:
        print(f"!!! 运行 [{mrs_file}] 异常: {e}")
        return False, staged_pairs


def cleanup_temp_files(staged_pairs: List[Tuple[str, str]]) -> None:
    """清理失败或中止残留的临时文件"""
    for tmp_path, _ in staged_pairs:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass


# ======================== 6. 主流程 ========================

def main() -> int:
    mihomo_bin = check_mihomo()

    # 1. 构建必选与可选 URL 集合（自动去重，必选优先）
    required_urls: Set[str] = set(REQUIRED_URLS)
    optional_urls: Set[str] = set(OPTIONAL_URLS)
    for svc, protocols in SERVICE_PROTOCOLS.items():
        for proto in protocols:
            optional_urls.add(BASE_URL.format(svc, proto))
    optional_urls -= required_urls

    # 2. 并发拉取 + 流式解析
    try:
        ipv4_sources, ipv6_sources = fetch_and_categorize(required_urls, optional_urls)
    except RuntimeError as e:
        print(f"\n致命错误：{e}")
        return 1

    # 3. CIDR 聚合精简、短前缀告警及总地址量/基线数量校验
    print("\n>>> 正在对 IPv4 进行 CIDR 聚合精简...")
    collapsed_v4: List[ipaddress.IPv4Network] = list(ipaddress.collapse_addresses(ipv4_sources.keys()))
    total_v4_addrs = sum(net.num_addresses for net in collapsed_v4)
    v4_pct = (total_v4_addrs / IPV4_TOTAL_SPACE) * 100
    print(
        f"    IPv4 原始: {len(ipv4_sources)} 条 -> 聚合后: {len(collapsed_v4)} 条 | "
        f"总覆盖地址: {total_v4_addrs:,} 个（占 IPv4 空间 {v4_pct:.2f}%）"
    )

    # 先打印短前缀告警，便于在熔断时直接定位问题网段及来源
    log_short_prefix_warnings("IPv4", collapsed_v4, ipv4_sources, WARN_IPV4_PREFIXLEN)

    # 先校验总地址量上限，避免异常大段吞并子网后误报“条目数低于下限”
    if total_v4_addrs > MAX_IPV4_TOTAL_ADDRESSES:
        print(
            f"\n致命错误：聚合后 IPv4 总地址数 ({total_v4_addrs:,}) 超过安全上限 "
            f"({MAX_IPV4_TOTAL_ADDRESSES:,})，中止写盘以防异常大段污染。"
        )
        return 1

    if len(collapsed_v4) < MIN_IPV4_COUNT:
        print(
            f"\n致命错误：聚合后 IPv4 条目数 ({len(collapsed_v4)}) 低于安全阈值 ({MIN_IPV4_COUNT})，"
            "中止写盘以防覆盖旧产物。"
        )
        return 1

    print("\n>>> 正在对 IPv6 进行 CIDR 聚合精简...")
    collapsed_v6: List[ipaddress.IPv6Network] = list(ipaddress.collapse_addresses(ipv6_sources.keys()))
    print(f"    IPv6 原始: {len(ipv6_sources)} 条 -> 聚合后: {len(collapsed_v6)} 条")
    log_short_prefix_warnings("IPv6", collapsed_v6, ipv6_sources, WARN_IPV6_PREFIXLEN)

    if len(collapsed_v6) < MIN_IPV6_COUNT:
        print(
            f"\n致命错误：聚合后 IPv6 条目数 ({len(collapsed_v6)}) 低于安全阈值 ({MIN_IPV6_COUNT})，"
            "中止写盘以防覆盖旧产物或造成 IPv6/ALL 版本不一致。"
        )
        return 1

    lines_v4 = [str(net) for net in collapsed_v4]
    lines_v6 = [str(net) for net in collapsed_v6]
    lines_all = lines_v4 + lines_v6

    # 4. 并行写入临时文件并转码，全部成功后统一原子替换正式产物
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    print("\n>>> 并行生成临时 TXT 与二进制 MRS 产物...")
    tasks = [
        (lines_v4, OUTPUT_IPV4_TXT, OUTPUT_IPV4_MRS, mihomo_bin),
        (lines_v6, OUTPUT_IPV6_TXT, OUTPUT_IPV6_MRS, mihomo_bin),
        (lines_all, OUTPUT_ALL_TXT, OUTPUT_ALL_MRS, mihomo_bin),
    ]

    all_staged: List[Tuple[str, str]] = []
    all_ok = True

    with ThreadPoolExecutor(max_workers=len(tasks)) as executor:
        for success, staged_pairs in executor.map(stage_and_convert_single_task, tasks):
            all_staged.extend(staged_pairs)
            if not success:
                all_ok = False

    if not all_ok:
        cleanup_temp_files(all_staged)
        print("\n致命错误：存在转码失败的任务，已清理临时文件并保留旧产物未改动。")
        return 1

    try:
        for tmp_path, final_path in all_staged:
            os.replace(tmp_path, final_path)
    except OSError as e:
        cleanup_temp_files(all_staged)
        print(f"\n致命错误：原子替换正式产物失败: {e}")
        return 1

    print("\n>>> 全部作业处理完成，产物已原子更新！")
    return 0


if __name__ == "__main__":
    sys.exit(main())
