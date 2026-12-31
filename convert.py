import ipaddress
import os
import re
import shutil
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Set, Tuple, Union

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# 类型别名（避免依赖标准库私有类 ipaddress._BaseNetwork）
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# ======================== 1. 基础配置 ========================

# 必选规则源：任一拉取失败将中止构建，防止用残缺数据覆盖旧产物
REQUIRED_URLS: List[str] = [
    "https://github.com/DustinWin/geoip/releases/download/ips/netflixip.list",
]

# 可选独立规则源（按需扩展）
# 注：以下两个 QuixoticHeart 上游 IP-CIDR 源当前返回 404，确认去向或找到替代源前暂不启用
OPTIONAL_URLS: List[str] = [
    # "https://raw.githubusercontent.com/QuixoticHeart/rule-set/ruleset/meta/ipcidr/gfw.list",
    # "https://raw.githubusercontent.com/QuixoticHeart/rule-set/refs/heads/ruleset/meta/ipcidr/proxy.list",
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
MAX_OPTIONAL_FAILURES = 2              # 允许失败的可选源最大数量，超过则中止构建
MIN_IPV4_COUNT = 100                   # 聚合后 IPv4 最小条目数校验，防止上游空文件清空规则
MAX_RESPONSE_BYTES = 20 * 1024 * 1024  # 单规则源最大允许体积：20 MB
REQUEST_TIMEOUT = (10, 20)             # (连接超时, 读取超时) 秒
MIHOMO_TIMEOUT = 60                    # Mihomo 转码超时秒数

# 危险超网前缀拦截阈值（防止 0.0.0.0/0、::/0 等默认路由投毒）
MIN_IPV4_PREFIXLEN = 8
MIN_IPV6_PREFIXLEN = 16

# 严禁被任何超网覆盖的保留/内网/多播地址段
BLOCKED_IPV4_NETS: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
BLOCKED_IPV6_NETS: Tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("::ffff:0:0/96"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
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

# 允许提取的 Clash 逗号规则前缀（排除 SRC-IP-CIDR 等非目标规则）
ALLOWED_RULE_PREFIXES = frozenset({"IP-CIDR", "IP-CIDR6"})


# ======================== 2. 线程 Session 管理 ========================

_thread_local = threading.local()
_sessions_lock = threading.Lock()
_created_sessions: List[requests.Session] = []


def get_thread_session() -> requests.Session:
    """获取线程独立的 Session，配置状态码重试与适度连接池"""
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


# ======================== 3. 内核检查与 IP 校验 ========================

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
    安全校验：仅放行公网可路由单播网段，拦截默认路由、异常超网及保留/私有网段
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
        # 仅在网段大于 /16 时检查是否吞并私网/保留段，兼顾性能与安全
        if net.prefixlen < 16 and any(net.overlaps(blocked) for blocked in BLOCKED_IPV4_NETS):
            return False
    else:
        if net.prefixlen < MIN_IPV6_PREFIXLEN:
            return False
        if net.prefixlen <= 48 and any(net.overlaps(blocked) for blocked in BLOCKED_IPV6_NETS):
            return False

    return True


def clean_and_validate_ip(line: str) -> Tuple[Optional[IPNetwork], bool]:
    """
    清洗并解析单行 IP/CIDR
    返回值: (解析后的安全公网网段或 None, 是否因命中危险/保留网段被拦截)
    """
    # 存在注释符号时截断注释
    if "#" in line or ";" in line or "//" in line:
        for comment_symbol in ("#", ";", "//"):
            pos = line.find(comment_symbol)
            if pos != -1:
                line = line[:pos]

    clean_line = line.strip(" \t\r\n-+*'\"")
    if not clean_line:
        return None, False

    # 严格解析 Clash 逗号规则格式，仅接收 IP-CIDR / IP-CIDR6
    if "," in clean_line:
        parts = [p.strip(" \t\r\n'\"") for p in clean_line.split(",")]
        if len(parts) < 2 or parts[0].upper() not in ALLOWED_RULE_PREFIXES:
            return None, False
        candidate = parts[1]
    else:
        candidate = clean_line

    if not candidate or not RE_FAST_IP.match(candidate):
        return None, False

    try:
        if ":" in candidate:
            net: IPNetwork = ipaddress.IPv6Network(candidate, strict=False)
        else:
            net = ipaddress.IPv4Network(candidate, strict=False)
    except ValueError:
        return None, False

    if not is_safe_public_network(net):
        return None, True

    return net, False


# ======================== 4. 并发下载与流式解析 ========================

def format_url_label(url: str) -> str:
    url_parts = url.rstrip("/").split("/")
    return f"{url_parts[-2]}/{url_parts[-1]}" if len(url_parts) >= 2 else url_parts[-1]


def fetch_and_parse_worker(
    url: str,
) -> Tuple[str, Set[ipaddress.IPv4Network], Set[ipaddress.IPv6Network], int, Optional[Exception]]:
    """工作线程：执行流式 HTTP 下载与逐行解析，限制最大响应体积"""
    session = get_thread_session()
    v4_set: Set[ipaddress.IPv4Network] = set()
    v6_set: Set[ipaddress.IPv6Network] = set()
    rejected_count = 0

    try:
        with session.get(url, timeout=REQUEST_TIMEOUT, stream=True) as resp:
            resp.raise_for_status()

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

            total_bytes = 0
            for raw_line in resp.iter_lines():
                total_bytes += len(raw_line) + 1
                if total_bytes > MAX_RESPONSE_BYTES:
                    raise ValueError(f"响应流体积超过上限 ({MAX_RESPONSE_BYTES // (1024 * 1024)} MB)")
                if not raw_line:
                    continue

                line = raw_line.decode("utf-8", errors="ignore")
                net, was_rejected = clean_and_validate_ip(line)
                if was_rejected:
                    rejected_count += 1
                    continue
                if net is not None:
                    if net.version == 4:
                        v4_set.add(net)
                    else:
                        v6_set.add(net)

        return url, v4_set, v6_set, rejected_count, None
    except Exception as e:
        return url, v4_set, v6_set, rejected_count, e


def fetch_and_categorize(
    required_urls: Set[str],
    optional_urls: Set[str],
) -> Tuple[Set[ipaddress.IPv4Network], Set[ipaddress.IPv6Network]]:
    """并发 I/O 拉取并流式解析所有规则源，按必选/可选策略执行失败熔断"""
    all_urls = required_urls | optional_urls
    if not all_urls:
        raise RuntimeError("未配置任何有效的规则源 URL。")

    ipv4_networks: Set[ipaddress.IPv4Network] = set()
    ipv6_networks: Set[ipaddress.IPv6Network] = set()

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
                url, v4_set, v6_set, rejected_count, error = future.result()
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

                v4_before = len(ipv4_networks)
                v6_before = len(ipv6_networks)

                ipv4_networks.update(v4_set)
                ipv6_networks.update(v6_set)

                v4_added = len(ipv4_networks) - v4_before
                v6_added = len(ipv6_networks) - v6_before
                reject_note = f", 已拦截危险/保留网段={rejected_count} 条" if rejected_count else ""
                print(
                    f"    - [{label}] 解析完成，新增有效唯一网段: "
                    f"IPv4={v4_added} 个, IPv6={v6_added} 个{reject_note}"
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

    return ipv4_networks, ipv6_networks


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
        print(f"    - 警告：[{txt_file}] 无有效数据，跳过生成。")
        return True, []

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
            timeout=MIHOMO_TIMEOUT,
        )
        if result.returncode == 0 and os.path.isfile(mrs_tmp):
            txt_kb = os.path.getsize(txt_tmp) / 1024
            mrs_kb = os.path.getsize(mrs_tmp) / 1024
            print(f"    - [OK] {txt_file} ({txt_kb:.1f} KB) -> {mrs_file} ({mrs_kb:.1f} KB)")
            return True, staged_pairs

        details = "\n".join(
            part for part in (result.stdout.strip(), result.stderr.strip()) if part
        )
        print(f"!!! [{mrs_file}] 转换失败 (Exit Code {result.returncode}) !!!\n{details}")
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
        ipv4_nets, ipv6_nets = fetch_and_categorize(required_urls, optional_urls)
    except RuntimeError as e:
        print(f"\n致命错误：{e}")
        return 1

    # 3. CIDR 聚合精简与基线数量校验
    print("\n>>> 正在对 IPv4 进行 CIDR 聚合精简...")
    lines_v4 = [str(net) for net in ipaddress.collapse_addresses(ipv4_nets)]
    print(f"    IPv4 原始: {len(ipv4_nets)} 条 -> 聚合后: {len(lines_v4)} 条")

    if len(lines_v4) < MIN_IPV4_COUNT:
        print(
            f"\n致命错误：聚合后 IPv4 条目数 ({len(lines_v4)}) 低于安全阈值 ({MIN_IPV4_COUNT})，"
            "中止写盘以防覆盖旧产物。"
        )
        return 1

    print("\n>>> 正在对 IPv6 进行 CIDR 聚合精简...")
    lines_v6 = [str(net) for net in ipaddress.collapse_addresses(ipv6_nets)]
    print(f"    IPv6 原始: {len(ipv6_nets)} 条 -> 聚合后: {len(lines_v6)} 条")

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
