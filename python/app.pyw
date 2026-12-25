import atexit
import base64
import ctypes
import ctypes.wintypes as wt
import glob
import hashlib
import json
import math
import os
import queue
import re
import shutil
import signal
import sqlite3
import tempfile
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
import winreg
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pystray
from PIL import Image, ImageDraw

BASE_DIR = Path(__file__).resolve().parent
# 兼容脚本位于 python/ 子目录时的项目根目录查找
ROOT_DIR = BASE_DIR.parent if (BASE_DIR.parent / "ui" / "index.html").exists() else BASE_DIR
CONFIG_PATH = ROOT_DIR / "config.json"
RULES_PATH = ROOT_DIR / "rules.json"
UI_INDEX_PATH = ROOT_DIR / "ui" / "index.html"
FW_PREFIX = "V2Helper_NoPhysUDP_"
MAX_LOG_BYTES = 10 * 1024 * 1024


def _detect_is_zh() -> bool:
    try:
        fn = ctypes.windll.kernel32.GetUserDefaultUILanguage
        fn.restype = ctypes.c_ushort
        return (fn() & 0x3FF) == 0x04  # LANG_CHINESE
    except Exception:
        return False


IS_ZH = _detect_is_zh()


def _t(zh: str, en: str) -> str:
    return zh if IS_ZH else en


DEFAULT_CONFIG = {
    "v2rayn_dir": "",
    "log_dir": "",
    "log_prefix": "Vaccess_",
    "geosite_path": "",
    "geosite_tags": ["CN", "APPLE-CN"],
    "proxy_host": "127.0.0.1",
    "proxy_port": 10808,
    "listen_host": "127.0.0.1",
    "listen_port": 18080,
    "tun_keywords": ["tun", "wintun", "sing", "v2ray", "xray", "utun"],
    "open_browser_on_start": False,
    "auto_toggle_udp_with_tun": True,
    "tun_udp_allow_delay_ms": 2500,
    "auto_paused_fw_rules": [],
    "auto_disable_tun_with_apps": True,
    "tun_conflict_apps": ["uu.exe"],
    "tun_conflict_nic_keywords": ["uu", "netease", "leigod", "qiyou", "xunyou", "biubiu"],
}

DEFAULT_CHINA_DOMAINS = [
    "cn", "baidu.com", "qq.com", "taobao.com", "jd.com", "bilibili.com",
    "zhihu.com", "douyin.com", "163.com", "sina.com.cn", "weibo.com",
]

LOG_PATTERN = re.compile(
    r"(?P<time>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+"
    r".*?accepted\s+(?:(?P<proto>tcp|udp|https?):)?(?://)?(?P<host>\[[0-9a-fA-F:]+\]|[a-zA-Z0-9\.\-]+)(?::(?P<port>\d+))?(?:/\S*)?"
    r"(?:\s+\[(?P<inbound>[^\]]+?)\s*(?:->|>>)\s*(?P<outbound>[^\]]+)\])?",
    re.IGNORECASE,
)

ERROR_LOG_PATTERN = re.compile(
    r"(?P<time>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+.*?"
    r"(?:taking detour \[(?P<outbound>[^\]]+)\]|(?P<default>default route))\s+for\s+"
    r"\[(?P<proto>tcp|udp):(?P<host>\[[0-9a-fA-F:]+\]|[a-zA-Z0-9\.\-]+):(?P<port>\d+)\]",
    re.IGNORECASE,
)


def _read_varint(buf: bytes, pos: int):
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def _skip_field(buf: bytes, pos: int, wire_type: int):
    if wire_type == 0:
        _, pos = _read_varint(buf, pos)
    elif wire_type == 1:
        pos += 8
    elif wire_type == 2:
        length, pos = _read_varint(buf, pos)
        pos += length
    elif wire_type == 5:
        pos += 4
    else:
        raise ValueError(f"Unsupported wire type: {wire_type}")
    return pos


def _parse_domain_msg(buf: bytes, start: int, end: int):
    d_type = 0
    value = ""
    pos = start
    while pos < end:
        tag, pos = _read_varint(buf, pos)
        field_num, wire_type = tag >> 3, tag & 7
        if field_num == 1 and wire_type == 0:
            d_type, pos = _read_varint(buf, pos)
        elif field_num == 2 and wire_type == 2:
            length, pos = _read_varint(buf, pos)
            value = buf[pos:pos + length].decode("utf-8", errors="ignore").strip().lower()
            pos += length
        else:
            pos = _skip_field(buf, pos, wire_type)
    return d_type, value


def parse_geosite_dat(dat_path: str, target_tags: list[str]):
    data = Path(dat_path).read_bytes()
    targets = {t.upper() for t in target_tags}
    suffix_raw = set()
    full_raw = set()

    pos, total = 0, len(data)
    while pos < total:
        tag, pos = _read_varint(data, pos)
        field_num, wire_type = tag >> 3, tag & 7
        if field_num == 1 and wire_type == 2:
            entry_len, pos = _read_varint(data, pos)
            entry_end = pos + entry_len

            e_pos = pos
            country_code = ""
            domain_spans = []
            while e_pos < entry_end:
                e_tag, e_pos = _read_varint(data, e_pos)
                e_field, e_wire = e_tag >> 3, e_tag & 7
                if e_field == 1 and e_wire == 2:
                    s_len, e_pos = _read_varint(data, e_pos)
                    country_code = data[e_pos:e_pos + s_len].decode("utf-8", errors="ignore").upper()
                    e_pos += s_len
                elif e_field == 2 and e_wire == 2:
                    d_len, e_pos = _read_varint(data, e_pos)
                    domain_spans.append((e_pos, e_pos + d_len))
                    e_pos += d_len
                else:
                    e_pos = _skip_field(data, e_pos, e_wire)

            if country_code in targets:
                for d_start, d_end in domain_spans:
                    d_type, val = _parse_domain_msg(data, d_start, d_end)
                    if not val:
                        continue
                    if d_type == 2:
                        suffix_raw.add(val.lstrip("."))
                    elif d_type == 3:
                        full_raw.add(val.lstrip("."))

            pos = entry_end
        else:
            pos = _skip_field(data, pos, wire_type)

    dedup_suffix = set()
    for dom in sorted(suffix_raw, key=lambda s: (s.count("."), len(s))):
        parts = dom.split(".")
        if any(".".join(parts[i:]) in dedup_suffix for i in range(1, len(parts))):
            continue
        dedup_suffix.add(dom)

    dedup_full = set()
    for dom in full_raw:
        parts = dom.split(".")
        if any(".".join(parts[i:]) in dedup_suffix for i in range(len(parts))):
            continue
        dedup_full.add(dom)

    return sorted(dedup_suffix), sorted(dedup_full)


def build_bloom_filter(suffix_list: list[str], full_list: list[str], fp_rate: float = 0.0001):
    items = list(suffix_list) + ["=" + d for d in full_list]
    n = max(len(items), 1)
    m = max(64, int(math.ceil(-n * math.log(fp_rate) / (math.log(2) ** 2))))
    k = max(1, min(16, int(round((m / n) * math.log(2)))))
    bits = bytearray((m + 7) // 8)

    for s in items:
        h1 = 0x811c9dc5
        h2 = 0x9e3779b1
        for ch in s:
            c = ord(ch)
            h1 = ((h1 ^ c) * 0x01000193) & 0xffffffff
            h2 = ((h2 ^ c) * 0x85ebca6b) & 0xffffffff
        h2 ^= (h2 >> 16)
        for i in range(k):
            idx = ((h1 + i * h2) & 0xffffffff) % m
            bits[idx >> 3] |= (1 << (idx & 7))

    b64 = base64.b64encode(bytes(bits)).decode("ascii")
    return m, k, b64


def normalize_domain(raw: str) -> str:
    s = raw.strip().lower()
    if not s:
        return ""
    if "://" in s:
        s = urllib.parse.urlparse(s).hostname or ""
    else:
        s = s.split("/")[0].split(":")[0]
    return s.strip(".")


REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    if os.name != "nt" or is_admin():
        return False
    try:
        exe = sys.executable
        if exe.lower().endswith("python.exe"):
            candidate = Path(exe).with_name("pythonw.exe")
            if candidate.exists():
                exe = str(candidate)
        params = " ".join(f'"{a}"' for a in sys.argv)
        ret = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe, params, str(ROOT_DIR), 1
        )
        return ret > 32
    except Exception:
        return False


def _refresh_wininet():
    wininet = ctypes.windll.wininet
    wininet.InternetSetOptionW(0, 39, 0, 0)
    wininet.InternetSetOptionW(0, 37, 0, 0)


def set_system_pac(pac_url: str):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, pac_url)
    _refresh_wininet()


def clear_system_pac():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
            try:
                winreg.DeleteValue(key, "AutoConfigURL")
            except FileNotFoundError:
                pass
        _refresh_wininet()
    except OSError:
        pass


class _IP_ADAPTER_ADDRESSES_LH(ctypes.Structure):
    pass


_IP_ADAPTER_ADDRESSES_LH._fields_ = [
    ("Length", wt.ULONG),
    ("IfIndex", wt.DWORD),
    ("Next", ctypes.POINTER(_IP_ADAPTER_ADDRESSES_LH)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.c_void_p),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix", wt.LPWSTR),
    ("Description", wt.LPWSTR),
    ("FriendlyName", wt.LPWSTR),
    ("PhysicalAddress", wt.BYTE * 8),
    ("PhysicalAddressLength", wt.DWORD),
    ("Flags", wt.DWORD),
    ("Mtu", wt.DWORD),
    ("IfType", wt.DWORD),
    ("OperStatus", ctypes.c_int),
]

IGNORE_NIC_KEYWORDS = [
    "wfp ", "qos packet scheduler", "lightweight filter", "filter driver",
    "hyper-v virtual switch", "vswitch", "vethernet",
    "virtual filtering platform", "npcap", "teredo",
    "isatap", "6to4", "本地连接*", "local area connection*",
]


def _get_interface_infos_via_iphlpapi():
    iphlpapi = ctypes.windll.iphlpapi
    family = 0  # AF_UNSPEC
    flags = 0x0000  # GAA_FLAG_NONE
    size = wt.ULONG(15000)
    buf = ctypes.create_string_buffer(size.value)

    for _ in range(3):
        ret = iphlpapi.GetAdaptersAddresses(family, flags, None, buf, ctypes.byref(size))
        if ret == 0:
            break
        if ret == 111:  # ERROR_BUFFER_OVERFLOW
            buf = ctypes.create_string_buffer(size.value + 4096)
            continue
        return None

    result = []
    seen = set()
    ptr = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES_LH))
    while ptr:
        addr = ptr.contents
        if addr.OperStatus == 1 and addr.IfType not in (24, 131):  # IfOperStatusUp, exclude Loopback/Tunnel
            name = (addr.FriendlyName or "").strip()
            desc = (addr.Description or "").strip()
            low_name = name.lower()
            low_desc = desc.lower()
            if name and low_name not in seen:
                if not any(k in low_name or k in low_desc for k in IGNORE_NIC_KEYWORDS):
                    seen.add(low_name)
                    result.append((name, desc))
        ptr = addr.Next
    return result


def get_connected_interface_infos() -> list[tuple[str, str]]:
    """返回 [(FriendlyName, Description), ...]，同时检查名称与驱动描述以防 TUN 改名误判。"""
    via_api = _get_interface_infos_via_iphlpapi()
    if via_api is not None:
        return via_api

    try:
        out = subprocess.check_output(
            ["netsh", "interface", "show", "interface"],
            creationflags=0x08000000,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        try:
            text = out.decode("mbcs")
        except UnicodeDecodeError:
            text = out.decode("utf-8", errors="ignore")
    except Exception:
        return []

    connected = []
    seen = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("-"):
            continue
        if ("已连接" in line) or ("Connected" in line):
            parts = line.split(None, 3)
            if len(parts) >= 4:
                name = parts[3].strip()
                low_name = name.lower()
                if any(k in low_name for k in IGNORE_NIC_KEYWORDS):
                    continue
                if low_name not in seen:
                    seen.add(low_name)
                    connected.append((name, ""))
    return connected


def is_conflict_nic(name: str, desc: str, exclude_keywords: list[str] | None) -> bool:
    if not exclude_keywords:
        return False
    low_name = (name or "").lower()
    low_desc = (desc or "").lower()
    return any(k and (k in low_name or k in low_desc) for k in exclude_keywords)


def is_tun_interface(name: str, desc: str, keywords: list[str], exclude_keywords: list[str] | None = None) -> bool:
    if is_conflict_nic(name, desc, exclude_keywords):
        return False
    low_name = (name or "").lower()
    low_desc = (desc or "").lower()
    return any(k and (k in low_name or k in low_desc) for k in keywords)


def normalize_app_name(raw: str) -> str:
    s = (raw or "").strip().strip('"').strip("'")
    if not s:
        return ""
    s = os.path.basename(s).strip().lower()
    if not s:
        return ""
    if not s.endswith(".exe"):
        s += ".exe"
    return s


def list_running_conflict_apps(target_apps: list[str]) -> list[str]:
    targets = {normalize_app_name(a) for a in (target_apps or []) if normalize_app_name(a)}
    if not targets:
        return []
    try:
        out = subprocess.check_output(
            ["tasklist", "/FO", "CSV", "/NH"],
            creationflags=0x08000000,
            stderr=subprocess.DEVNULL,
            timeout=4,
        )
        try:
            text = out.decode("mbcs")
        except UnicodeDecodeError:
            text = out.decode("utf-8", errors="ignore")
    except Exception:
        return []

    running = set()
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith('"'):
            continue
        end = line.find('"', 1)
        if end <= 1:
            continue
        exe = line[1:end].strip().lower()
        if exe in targets:
            running.add(exe)
    return sorted(running)


def read_v2rayn_tun_enabled(v2rayn_dir: str):
    if not v2rayn_dir:
        return None
    cfg_path = os.path.join(v2rayn_dir, "guiConfigs", "guiNConfig.json")
    if not os.path.isfile(cfg_path):
        return None
    try:
        data = json.loads(Path(cfg_path).read_text(encoding="utf-8-sig"))
        tun_obj = data.get("TunModeItem") or data.get("tunModeItem") or {}
        if "EnableTun" in tun_obj:
            return bool(tun_obj["EnableTun"])
        if "enableTun" in tun_obj:
            return bool(tun_obj["enableTun"])
    except Exception:
        pass
    return None


def set_v2rayn_tun_and_restart(v2rayn_dir: str, enable_tun: bool):
    if not v2rayn_dir or not os.path.isdir(v2rayn_dir):
        return False, _t("未配置有效的 v2rayN 目录", "Valid v2rayN directory is not configured.")
    cfg_path = os.path.join(v2rayn_dir, "guiConfigs", "guiNConfig.json")
    exe_path = os.path.join(v2rayn_dir, "v2rayN.exe")
    if not os.path.isfile(cfg_path):
        return False, _t(f"未找到 {cfg_path}", f"Config not found: {cfg_path}")
    if not os.path.isfile(exe_path):
        return False, _t(f"未找到 {exe_path}", f"Executable not found: {exe_path}")

    try:
        # 1. 先尝试优雅关闭 v2rayN，再强制清理，防止退出时回写旧配置
        subprocess.run(
            ["taskkill", "/IM", "v2rayN.exe"],
            creationflags=0x08000000,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
        )
        time.sleep(0.8)
        subprocess.run(
            ["taskkill", "/F", "/T", "/IM", "v2rayN.exe"],
            creationflags=0x08000000,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
        )

        # 2. 清理位于 v2rayN 目录下的 sing-box / xray 内核进程，避免虚拟网卡残留
        norm_dir = os.path.abspath(v2rayn_dir).rstrip("\\/") + os.sep
        ps_kill = (
            f"$dir = {_ps_quote(norm_dir)}; "
            "Get-Process -Name sing-box,xray -ErrorAction SilentlyContinue | "
            "Where-Object { $_.Path -and $_.Path.StartsWith($dir, [System.StringComparison]::OrdinalIgnoreCase) } | "
            "Stop-Process -Force -ErrorAction SilentlyContinue"
        )
        try:
            _run_ps(ps_kill, require_admin=False, timeout=8)
        except Exception:
            pass

        time.sleep(0.35)

        # 3. 修改 guiNConfig.json 中的 EnableTun
        data = json.loads(Path(cfg_path).read_text(encoding="utf-8-sig"))
        if isinstance(data.get("TunModeItem"), dict):
            tun_obj = data["TunModeItem"]
        elif isinstance(data.get("tunModeItem"), dict):
            tun_obj = data["tunModeItem"]
        else:
            tun_obj = {}
            data["TunModeItem"] = tun_obj

        if "enableTun" in tun_obj and "EnableTun" not in tun_obj:
            tun_obj["enableTun"] = bool(enable_tun)
        else:
            tun_obj["EnableTun"] = bool(enable_tun)

        Path(cfg_path).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

        # 4. 重新启动 v2rayN
        subprocess.Popen([exe_path], cwd=v2rayn_dir, close_fds=True)
        return True, "ok"
    except Exception as e:
        return False, str(e)


_v2_op_lock = threading.Lock()


def list_v2rayn_nodes(v2rayn_dir: str):
    """只读拷贝 guiNDB.db 扫描节点，返回 (current_index_id, nodes)。"""
    if not v2rayn_dir:
        return "", []
    cfg_path = os.path.join(v2rayn_dir, "guiConfigs", "guiNConfig.json")
    db_path = os.path.join(v2rayn_dir, "guiConfigs", "guiNDB.db")
    if not os.path.isfile(db_path):
        return "", []

    current_id = ""
    if os.path.isfile(cfg_path):
        try:
            cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8-sig"))
            current_id = str(cfg.get("IndexId") or cfg.get("indexId") or "")
        except Exception:
            pass

    tmp_db = os.path.join(tempfile.gettempdir(), f"v2helper_guiNDB_{os.getpid()}.db")
    try:
        shutil.copy2(db_path, tmp_db)
        con = sqlite3.connect(tmp_db)
        try:
            subs = {}
            try:
                for sid, srem, ssort in con.execute("SELECT id, remarks, sort FROM SubItem"):
                    subs[str(sid or "")] = (str(srem or "").strip(), int(ssort or 0))
            except Exception:
                pass

            rows = con.execute(
                "SELECT p.indexId, p.remarks, p.subid, p.address, COALESCE(e.sort, 999999) "
                "FROM ProfileItem p "
                "LEFT JOIN ProfileExItem e ON p.indexId = e.indexId "
                "ORDER BY COALESCE(e.sort, 999999) ASC, p.remarks ASC"
            ).fetchall()
        finally:
            con.close()

        nodes = []
        for idx_id, rem, subid, addr, sort_val in rows:
            idx_s = str(idx_id or "").strip()
            if not idx_s:
                continue
            label = str(rem or "").strip() or str(addr or "").strip() or idx_s
            sub_s = str(subid or "").strip()
            sub_name, sub_sort = subs.get(sub_s, ("", 999999))
            nodes.append({
                "indexId": idx_s,
                "remarks": label,
                "subid": sub_s,
                "sub_remarks": sub_name,
                "sub_sort": sub_sort,
                "sort": int(sort_val or 0),
            })
        nodes.sort(key=lambda x: (x["sub_sort"], x["sort"], x["remarks"].lower()))
        return current_id, nodes
    except Exception:
        return current_id, []
    finally:
        try:
            if os.path.exists(tmp_db):
                os.remove(tmp_db)
        except Exception:
            pass


def switch_v2rayn_node_and_restart(v2rayn_dir: str, index_id: str, sub_id: str = ""):
    """安全退出 v2rayN -> 修改 guiNConfig.json 的 IndexId/SubIndexId -> 重启 v2rayN。"""
    if not v2rayn_dir or not os.path.isdir(v2rayn_dir):
        return False, _t("未配置有效的 v2rayN 目录", "Valid v2rayN directory is not configured.")
    cfg_path = os.path.join(v2rayn_dir, "guiConfigs", "guiNConfig.json")
    exe_path = os.path.join(v2rayn_dir, "v2rayN.exe")
    if not os.path.isfile(cfg_path) or not os.path.isfile(exe_path):
        return False, _t("未找到 v2rayN 配置或主程序", "v2rayN config or executable not found.")

    try:
        subprocess.run(
            ["taskkill", "/IM", "v2rayN.exe"],
            creationflags=0x08000000,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
        )
        time.sleep(0.8)
        subprocess.run(
            ["taskkill", "/F", "/T", "/IM", "v2rayN.exe"],
            creationflags=0x08000000,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
        )

        norm_dir = os.path.abspath(v2rayn_dir).rstrip("\\/") + os.sep
        ps_kill = (
            f"$dir = {_ps_quote(norm_dir)}; "
            "Get-Process -Name sing-box,xray -ErrorAction SilentlyContinue | "
            "Where-Object { $_.Path -and $_.Path.StartsWith($dir, [System.StringComparison]::OrdinalIgnoreCase) } | "
            "Stop-Process -Force -ErrorAction SilentlyContinue"
        )
        try:
            _run_ps(ps_kill, require_admin=False, timeout=8)
        except Exception:
            pass

        time.sleep(0.35)

        data = json.loads(Path(cfg_path).read_text(encoding="utf-8-sig"))
        if "indexId" in data and "IndexId" not in data:
            data["indexId"] = index_id
        else:
            data["IndexId"] = index_id
        if sub_id is not None:
            if "subIndexId" in data and "SubIndexId" not in data:
                data["subIndexId"] = sub_id
            elif "SubIndexId" in data or sub_id:
                data["SubIndexId"] = sub_id

        Path(cfg_path).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        subprocess.Popen([exe_path], cwd=v2rayn_dir, close_fds=True)
        return True, "ok"
    except Exception as e:
        return False, str(e)


def list_v2rayn_routings(v2rayn_dir: str):
    """只读拷贝 guiNDB.db 扫描路由规则，返回 (current_routing_id, routings)。"""
    if not v2rayn_dir:
        return "", []
    cfg_path = os.path.join(v2rayn_dir, "guiConfigs", "guiNConfig.json")
    db_path = os.path.join(v2rayn_dir, "guiConfigs", "guiNDB.db")
    if not os.path.isfile(db_path):
        return "", []

    fallback_id = ""
    if os.path.isfile(cfg_path):
        try:
            cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8-sig"))
            rb = cfg.get("RoutingBasicItem") or cfg.get("routingBasicItem") or {}
            fallback_id = str(rb.get("RoutingIndexId") or rb.get("routingIndexId") or "").strip()
        except Exception:
            pass

    tmp_db = os.path.join(tempfile.gettempdir(), f"v2helper_guiNDB_routing_{os.getpid()}.db")
    try:
        shutil.copy2(db_path, tmp_db)
        for suffix in ("-wal", "-shm"):
            if os.path.isfile(db_path + suffix):
                try:
                    shutil.copy2(db_path + suffix, tmp_db + suffix)
                except Exception:
                    pass

        con = sqlite3.connect(tmp_db)
        try:
            rows = con.execute(
                "SELECT id, remarks, COALESCE(sort, 999999), COALESCE(IsActive, 0), COALESCE(enabled, 1) "
                "FROM RoutingItem "
                "WHERE COALESCE(locked, 0) = 0 "
                "ORDER BY COALESCE(sort, 999999) ASC, remarks ASC"
            ).fetchall()
        finally:
            con.close()

        raw_list = []
        for rid, rem, sort_val, is_active, enabled in rows:
            rid_s = str(rid or "").strip()
            if not rid_s:
                continue
            rem_s = str(rem or "").strip()
            if rem_s.lower() == "locked":
                continue
            item = {
                "id": rid_s,
                "remarks": rem_s or rid_s,
                "sort": int(sort_val or 999999),
                "is_active": bool(int(is_active or 0)),
            }
            raw_list.append((item, bool(int(enabled if enabled is not None else 1))))

        enabled_only = [it for it, en in raw_list if en]
        routings = enabled_only if enabled_only else [it for it, _ in raw_list]
        current_id = next((r["id"] for r in routings if r["is_active"]), fallback_id)
        return current_id, routings
    except Exception:
        return fallback_id, []
    finally:
        for suffix in ("", "-wal", "-shm"):
            try:
                if os.path.exists(tmp_db + suffix):
                    os.remove(tmp_db + suffix)
            except Exception:
                pass


def switch_v2rayn_routing_and_restart(v2rayn_dir: str, routing_id: str):
    """安全退出 v2rayN -> 更新 guiNDB.db RoutingItem.IsActive -> 重启 v2rayN。"""
    if not v2rayn_dir or not os.path.isdir(v2rayn_dir):
        return False, _t("未配置有效的 v2rayN 目录", "Valid v2rayN directory is not configured.")
    db_path = os.path.join(v2rayn_dir, "guiConfigs", "guiNDB.db")
    cfg_path = os.path.join(v2rayn_dir, "guiConfigs", "guiNConfig.json")
    exe_path = os.path.join(v2rayn_dir, "v2rayN.exe")
    if not os.path.isfile(db_path) or not os.path.isfile(exe_path):
        return False, _t("未找到 v2rayN 数据库或主程序", "v2rayN database or executable not found.")

    try:
        subprocess.run(
            ["taskkill", "/IM", "v2rayN.exe"],
            creationflags=0x08000000,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
        )
        time.sleep(0.8)
        subprocess.run(
            ["taskkill", "/F", "/T", "/IM", "v2rayN.exe"],
            creationflags=0x08000000,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
        )

        norm_dir = os.path.abspath(v2rayn_dir).rstrip("\\/") + os.sep
        ps_kill = (
            f"$dir = {_ps_quote(norm_dir)}; "
            "Get-Process -Name sing-box,xray -ErrorAction SilentlyContinue | "
            "Where-Object { $_.Path -and $_.Path.StartsWith($dir, [System.StringComparison]::OrdinalIgnoreCase) } | "
            "Stop-Process -Force -ErrorAction SilentlyContinue"
        )
        try:
            _run_ps(ps_kill, require_admin=False, timeout=8)
        except Exception:
            pass

        time.sleep(0.35)

        con = sqlite3.connect(db_path)
        try:
            with con:
                con.execute("UPDATE RoutingItem SET IsActive = 0 WHERE COALESCE(locked, 0) = 0")
                con.execute("UPDATE RoutingItem SET IsActive = 1 WHERE id = ?", (routing_id,))
        finally:
            con.close()

        if os.path.isfile(cfg_path):
            try:
                data = json.loads(Path(cfg_path).read_text(encoding="utf-8-sig"))
                rb = data.get("RoutingBasicItem") if isinstance(data.get("RoutingBasicItem"), dict) else (
                    data.get("routingBasicItem") if isinstance(data.get("routingBasicItem"), dict) else None
                )
                if rb is not None:
                    key = "RoutingIndexId" if "RoutingIndexId" in rb else ("routingIndexId" if "routingIndexId" in rb else None)
                    if key and rb.get(key):
                        rb[key] = routing_id
                        Path(cfg_path).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
            except Exception:
                pass

        subprocess.Popen([exe_path], cwd=v2rayn_dir, close_fds=True)
        return True, "ok"
    except Exception as e:
        return False, str(e)


def _run_ps(script: str, require_admin: bool = False, timeout: int = 20):
    wrapped = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8;\n" + script
    encoded = base64.b64encode(wrapped.encode("utf-16le")).decode("ascii")

    if require_admin and not is_admin():
        elevate_cmd = (
            f"Start-Process powershell.exe -Verb RunAs -Wait -WindowStyle Hidden "
            f"-ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','{encoded}'"
        )
        subprocess.run(
            ["powershell", "-NoProfile", "-Command", elevate_cmd],
            creationflags=0x08000000,
            timeout=timeout,
            check=True,
        )
        return ""

    out = subprocess.check_output(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
        creationflags=0x08000000,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )
    return out.decode("utf-8", errors="ignore").strip()


def _ps_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def detect_v2rayn_dir() -> str:
    ps = "(Get-Process -Name v2rayN -ErrorAction SilentlyContinue | Where-Object { $_.Path } | Select-Object -First 1).Path"
    try:
        exe_path = _run_ps(ps, require_admin=False, timeout=6).strip()
        if exe_path and os.path.isfile(exe_path):
            return os.path.dirname(exe_path)
    except Exception:
        pass
    return ""


def detect_browsers() -> list[dict]:
    candidates = [
        ("Chrome", [
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), r"Google\Chrome\Application\chrome.exe"),
            os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), r"Google\Chrome\Application\chrome.exe"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Google\Chrome\Application\chrome.exe"),
        ]),
        ("Edge", [
            os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), r"Microsoft\Edge\Application\msedge.exe"),
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), r"Microsoft\Edge\Application\msedge.exe"),
        ]),
        ("Brave", [
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), r"BraveSoftware\Brave-Browser\Application\brave.exe"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        ]),
        ("Firefox", [
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), r"Mozilla Firefox\firefox.exe"),
            os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), r"Mozilla Firefox\firefox.exe"),
        ]),
    ]
    found = []
    seen = set()
    for label, paths in candidates:
        for p in paths:
            if p and os.path.isfile(p) and p.lower() not in seen:
                seen.add(p.lower())
                found.append({"name": label, "path": p})
                break
    return found


def list_running_processes():
    ps = (
        "Get-Process | Where-Object { $_.Path } | "
        "Select-Object @{n='name';e={$_.ProcessName}}, @{n='path';e={$_.Path}} | "
        "Sort-Object path -Unique | ConvertTo-Json -Compress"
    )
    try:
        raw = _run_ps(ps, require_admin=False, timeout=10)
        if not raw:
            return []
        data = json.loads(raw)
        if isinstance(data, dict):
            data = [data]
        result = []
        for item in data:
            p = item.get("path", "")
            low = p.lower()
            if low.startswith(r"c:\windows\system32") or low.startswith(r"c:\windows\syswow64"):
                continue
            result.append({"name": item.get("name", ""), "path": p})
        result.sort(key=lambda x: x["name"].lower())
        return result
    except Exception:
        return []


def list_firewall_rules():
    ps = (
        f"$rules = Get-NetFirewallRule -DisplayName '{FW_PREFIX}*' -ErrorAction SilentlyContinue; "
        "if (-not $rules) { '[]'; exit } "
        "$out = foreach ($r in $rules) { "
        "  $app = ($r | Get-NetFirewallApplicationFilter).Program; "
        "  $if = ($r | Get-NetFirewallInterfaceFilter).InterfaceAlias; "
        "  [PSCustomObject]@{ "
        "    name = $r.DisplayName; "
        "    enabled = ($r.Enabled -eq 'True'); "
        "    program = $app; "
        "    interfaces = @($if) "
        "  } "
        "}; "
        "$out | ConvertTo-Json -Compress"
    )
    try:
        raw = _run_ps(ps, require_admin=False, timeout=10)
        if not raw:
            return []
        data = json.loads(raw)
        if isinstance(data, dict):
            data = [data]
        for r in data:
            ifaces = r.get("interfaces") or []
            if isinstance(ifaces, str):
                ifaces = [ifaces]
            r["interfaces"] = [i for i in ifaces if i]
        return data
    except Exception:
        return []


def add_firewall_rule(program_path: str, interfaces: list[str], enabled: bool = True):
    prog = program_path.strip().strip('"').strip("'")
    if not prog or not prog.lower().endswith(".exe"):
        return False, _t("请输入有效的 .exe 程序路径", "Please enter a valid .exe program path.")
    clean_ifaces = [i for i in dict.fromkeys(interfaces) if i and i.lower() != "any"]
    if not clean_ifaces:
        return False, _t("请至少选择一个物理网卡", "Please select at least one physical NIC.")

    exe_name = os.path.splitext(os.path.basename(prog))[0]
    short_hash = hashlib.md5(prog.lower().encode("utf-8")).hexdigest()[:6]
    rule_name = f"{FW_PREFIX}{exe_name}_{short_hash}"

    if_array = "@(" + ",".join(_ps_quote(i) for i in clean_ifaces) + ")"
    enabled_val = "True" if enabled else "False"
    ps = (
        f"Remove-NetFirewallRule -DisplayName {_ps_quote(rule_name)} -ErrorAction SilentlyContinue; "
        f"New-NetFirewallRule -DisplayName {_ps_quote(rule_name)} "
        f"-Direction Outbound -Action Block -Protocol UDP -Enabled {enabled_val} "
        f"-Program {_ps_quote(prog)} -InterfaceAlias {if_array} -Profile Any | Out-Null"
    )
    try:
        _run_ps(ps, require_admin=True, timeout=20)
        return True, rule_name
    except Exception as e:
        return False, _t(
            f"添加失败（可能取消了 UAC 授权）: {e}",
            f"Failed to add rule (UAC may have been canceled): {e}",
        )


def toggle_firewall_rule(rule_name: str, enabled: bool):
    if not rule_name.startswith(FW_PREFIX):
        return False, _t("仅允许操作本工具创建的规则", "Only rules created by this tool can be modified.")
    val = "True" if enabled else "False"
    ps = f"Set-NetFirewallRule -DisplayName {_ps_quote(rule_name)} -Enabled {val}"
    try:
        _run_ps(ps, require_admin=True, timeout=20)
        return True, "ok"
    except Exception as e:
        return False, str(e)


def set_firewall_rules_enabled(rule_names: list[str], enabled: bool, allow_uac: bool = False):
    valid = [n for n in dict.fromkeys(rule_names) if n and n.startswith(FW_PREFIX)]
    if not valid:
        return True, []
    if not allow_uac and not is_admin():
        return False, []
    val = "True" if enabled else "False"
    cmds = [
        f"Set-NetFirewallRule -DisplayName {_ps_quote(name)} -Enabled {val} -ErrorAction SilentlyContinue"
        for name in valid
    ]
    try:
        _run_ps("; ".join(cmds), require_admin=allow_uac, timeout=25)
        return True, valid
    except Exception:
        return False, []


def delete_firewall_rule(rule_name: str):
    if not rule_name.startswith(FW_PREFIX):
        return False, _t("仅允许删除本工具创建的规则", "Only rules created by this tool can be deleted.")
    ps = f"Remove-NetFirewallRule -DisplayName {_ps_quote(rule_name)} -ErrorAction SilentlyContinue"
    try:
        _run_ps(ps, require_admin=True, timeout=20)
        return True, "ok"
    except Exception as e:
        return False, str(e)


def sync_new_interfaces_to_existing_rules(
    new_interfaces: list[str],
    tun_interfaces: list[str],
    tun_keywords: list[str],
    allow_uac: bool = False,
):
    """
    将缺失的在线物理网卡并入现有 V2Helper_NoPhysUDP_* 规则：
    1) 保留暂时离线的历史物理网卡（不洗掉），只剔除 TUN 网卡和 Any；
    2) 保留每条规则原有的 Enabled 状态（不会把停用/TUN 放行中的规则误改回启用）。
    """
    new_nics = [i for i in dict.fromkeys(new_interfaces) if i and i.lower() != "any"]
    if not new_nics:
        return [], []
    if not allow_uac and not is_admin():
        return [], []

    tun_lower = {t.lower() for t in tun_interfaces}
    kw_lower = [k.lower() for k in tun_keywords]
    existing_rules = list_firewall_rules()
    if not existing_rules:
        return [], []

    updates = []
    for r in existing_rules:
        rule_name = (r.get("name") or "").strip()
        prog = (r.get("program") or "").strip()
        if not rule_name.startswith(FW_PREFIX) or not prog:
            continue

        enabled = bool(r.get("enabled", True))
        existing_ifaces = []
        existing_lower = set()
        for nic in (r.get("interfaces") or []):
            if not nic:
                continue
            low = nic.lower()
            if low == "any" or low in tun_lower or any(k in low for k in kw_lower):
                continue
            if low not in existing_lower:
                existing_lower.add(low)
                existing_ifaces.append(nic)

        before_set = set(existing_lower)
        merged = list(existing_ifaces)
        for nic in new_nics:
            low = nic.lower()
            if low not in existing_lower:
                existing_lower.add(low)
                merged.append(nic)

        if existing_lower == before_set or not merged:
            continue

        updates.append((prog, rule_name, sorted(merged, key=str.lower), enabled))

    if not updates:
        return [], []

    # 合并为单次 PowerShell 调用，保留原 Enabled 状态
    cmds = []
    for prog, rule_name, ifaces, enabled in updates:
        if_array = "@(" + ",".join(_ps_quote(i) for i in ifaces) + ")"
        enabled_val = "True" if enabled else "False"
        cmds.append(
            f"Remove-NetFirewallRule -DisplayName {_ps_quote(rule_name)} -ErrorAction SilentlyContinue; "
            f"New-NetFirewallRule -DisplayName {_ps_quote(rule_name)} "
            f"-Direction Outbound -Action Block -Protocol UDP -Enabled {enabled_val} "
            f"-Program {_ps_quote(prog)} -InterfaceAlias {if_array} -Profile Any | Out-Null"
        )
    try:
        _run_ps("; ".join(cmds), require_admin=allow_uac, timeout=30)
        return [u[1] for u in updates], [os.path.basename(u[0]) for u in updates]
    except Exception:
        return [], []


class HelperState:
    def __init__(self):
        if not CONFIG_PATH.exists():
            CONFIG_PATH.write_text(json.dumps(DEFAULT_CONFIG, indent=2, ensure_ascii=False), encoding="utf-8")
        self.cfg = {**DEFAULT_CONFIG, **json.loads(CONFIG_PATH.read_text(encoding="utf-8"))}
        if not isinstance(self.cfg.get("auto_paused_fw_rules"), list):
            self.cfg["auto_paused_fw_rules"] = []
        self.cfg["tun_udp_allow_delay_ms"] = max(500, min(15000, int(self.cfg.get("tun_udp_allow_delay_ms", 2500))))
        self.cfg["auto_toggle_udp_with_tun"] = bool(self.cfg.get("auto_toggle_udp_with_tun", True))
        self.cfg["auto_disable_tun_with_apps"] = bool(self.cfg.get("auto_disable_tun_with_apps", True))
        if not isinstance(self.cfg.get("tun_conflict_apps"), list):
            self.cfg["tun_conflict_apps"] = list(DEFAULT_CONFIG["tun_conflict_apps"])
        if not isinstance(self.cfg.get("tun_conflict_nic_keywords"), list):
            self.cfg["tun_conflict_nic_keywords"] = list(DEFAULT_CONFIG["tun_conflict_nic_keywords"])

        if not self.cfg.get("v2rayn_dir") and not self.cfg.get("log_dir") and not self.cfg.get("geosite_path"):
            detected = detect_v2rayn_dir()
            if detected:
                self.cfg["v2rayn_dir"] = detected
                self._save_config()

        if not RULES_PATH.exists():
            RULES_PATH.write_text(
                json.dumps({"force_proxy": [], "force_direct": []}, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        self.rules = json.loads(RULES_PATH.read_text(encoding="utf-8"))
        self.rules.setdefault("force_proxy", [])
        self.rules.setdefault("force_direct", [])

        self.lock = threading.RLock()
        self.fw_lock = threading.Lock()
        self.config_version = 0
        self.china_suffix = []
        self.china_full = []
        self.bf_m = 64
        self.bf_k = 1
        self.bf_b64 = ""
        self.pac_version = 1
        self.pac_script = ""
        self.pac_size_kb = 0.0
        self.manual_paused = False
        self.tun_active = False
        self.tun_interfaces = []
        self.conflict_interfaces = []
        self.connected_interfaces = []
        self.conflict_apps_running = []
        self.conflict_tun_suspended = False
        self._last_conflict_action_ts = 0.0
        self._last_physical_interfaces = set()
        self._physical_baseline_ready = False
        self._last_sync_sig = ""
        self._last_sync_ts = 0.0
        self._tun_up_since: float | None = None
        self._tun_pause_applied = False
        self.auto_paused_fw_rules: list[str] = [
            n for n in self.cfg.get("auto_paused_fw_rules", [])
            if isinstance(n, str) and n.startswith(FW_PREFIX)
        ]
        self.pending_fw_notices = []
        self.current_mode = "INIT"
        self.current_log_file = ""
        self.logs = deque(maxlen=500)
        self.subscribers = set()
        self.stop_event = threading.Event()
        self.reload_geosite(apply_registry=False)

    def _save_config(self):
        with self.lock:
            self.cfg["auto_paused_fw_rules"] = list(self.auto_paused_fw_rules)
            CONFIG_PATH.write_text(json.dumps(self.cfg, indent=2, ensure_ascii=False), encoding="utf-8")

    def resolve_log_dir(self) -> str:
        with self.lock:
            if self.cfg.get("log_dir"):
                return self.cfg["log_dir"]
            if self.cfg.get("v2rayn_dir"):
                return os.path.join(self.cfg["v2rayn_dir"], "guiLogs")
            return ""

    def resolve_geosite_path(self) -> str:
        with self.lock:
            if self.cfg.get("geosite_path"):
                return self.cfg["geosite_path"]
            if self.cfg.get("v2rayn_dir"):
                return os.path.join(self.cfg["v2rayn_dir"], "bin", "geosite.dat")
            return ""

    def reload_geosite(self, apply_registry=True):
        geosite_path = self.resolve_geosite_path()
        tags = self.cfg.get("geosite_tags", ["CN", "APPLE-CN"])
        suffix, full = list(DEFAULT_CHINA_DOMAINS), []

        if geosite_path and os.path.isfile(geosite_path):
            try:
                suffix, full = parse_geosite_dat(geosite_path, tags)
            except Exception:
                pass

        m, k, b64 = build_bloom_filter(suffix, full)
        with self.lock:
            self.china_suffix = suffix
            self.china_full = full
            self.bf_m, self.bf_k, self.bf_b64 = m, k, b64
        self.rebuild_pac(apply_registry=apply_registry)

    def update_v2rayn_dir(self, raw_dir: str):
        d = raw_dir.strip().strip('"').strip("'")
        if d.lower().endswith(".exe"):
            d = os.path.dirname(d)
        if not d or not os.path.isdir(d):
            return False, _t("目录不存在，请检查路径", "Directory does not exist. Please check the path.")
        with self.lock:
            self.cfg["v2rayn_dir"] = d
            self.cfg["log_dir"] = ""
            self.cfg["geosite_path"] = ""
            self._save_config()
            self.config_version += 1
        self.reload_geosite(apply_registry=True)
        return True, _t("已保存并热重载 geosite 与日志监听", "Saved and reloaded geosite and log tailing.")

    def config_dict(self):
        with self.lock:
            log_dir = self.resolve_log_dir()
            geo_path = self.resolve_geosite_path()
            return {
                "v2rayn_dir": self.cfg.get("v2rayn_dir", ""),
                "log_dir": log_dir,
                "geosite_path": geo_path,
                "log_dir_exists": bool(log_dir and os.path.isdir(log_dir)),
                "geosite_exists": bool(geo_path and os.path.isfile(geo_path)),
                "auto_toggle_udp_with_tun": bool(self.cfg.get("auto_toggle_udp_with_tun", True)),
                "tun_udp_allow_delay_ms": int(self.cfg.get("tun_udp_allow_delay_ms", 2500)),
                "auto_disable_tun_with_apps": bool(self.cfg.get("auto_disable_tun_with_apps", True)),
                "tun_conflict_apps": list(self.cfg.get("tun_conflict_apps", [])),
                "tun_conflict_nic_keywords": list(self.cfg.get("tun_conflict_nic_keywords", [])),
            }

    def pac_url(self):
        return f"http://{self.cfg['listen_host']}:{self.cfg['listen_port']}/proxy.pac?v={self.pac_version}"

    def ui_url(self):
        return f"http://{self.cfg['listen_host']}:{self.cfg['listen_port']}/"

    def physical_interfaces(self):
        with self.lock:
            excluded = set(self.tun_interfaces) | set(self.conflict_interfaces)
            return [i for i in self.connected_interfaces if i not in excluded]

    def set_conflict_tun_config(self, enabled=None, apps=None, nic_keywords=None):
        with self.lock:
            if enabled is not None:
                self.cfg["auto_disable_tun_with_apps"] = bool(enabled)
                if not enabled:
                    self.conflict_tun_suspended = False
            if apps is not None and isinstance(apps, list):
                cleaned = list(dict.fromkeys(normalize_app_name(a) for a in apps if normalize_app_name(a)))
                self.cfg["tun_conflict_apps"] = cleaned
            if nic_keywords is not None and isinstance(nic_keywords, list):
                cleaned_kws = list(dict.fromkeys((k or "").strip().lower() for k in nic_keywords if (k or "").strip()))
                self.cfg["tun_conflict_nic_keywords"] = cleaned_kws
            self._save_config()

    def consume_fw_notices(self):
        with self.lock:
            notices = list(self.pending_fw_notices)
            self.pending_fw_notices.clear()
            return notices

    def add_fw_notice(self, msg: str):
        with self.lock:
            self.pending_fw_notices.append(msg)
            if len(self.pending_fw_notices) > 10:
                self.pending_fw_notices = self.pending_fw_notices[-10:]

    def remove_from_auto_paused(self, rule_name: str):
        with self.lock:
            before = len(self.auto_paused_fw_rules)
            self.auto_paused_fw_rules = [
                n for n in self.auto_paused_fw_rules if n.lower() != rule_name.lower()
            ]
            if len(self.auto_paused_fw_rules) != before:
                self._save_config()

    def pause_enabled_fw_rules_for_tun(self, allow_uac: bool = False):
        """开 TUN 且延迟确认通过后调用：只暂停当前处于 Enabled 状态的托管规则。"""
        with self.fw_lock:
            if not allow_uac and not is_admin():
                return False
            rules = list_firewall_rules()
            enabled_names = [
                r["name"] for r in rules
                if r.get("enabled") and (r.get("name") or "").startswith(FW_PREFIX)
            ]
            if enabled_names:
                ok, paused = set_firewall_rules_enabled(enabled_names, False, allow_uac=allow_uac)
                if not ok:
                    return False
                with self.lock:
                    merged = list(dict.fromkeys(self.auto_paused_fw_rules + paused))
                    self.auto_paused_fw_rules = merged
                    self._tun_pause_applied = True
                    self._save_config()
                self.add_fw_notice(_t(
                    f"TUN 模式已稳定开启，已自动暂停 {len(paused)} 条物理网卡 UDP 拦截规则（关 TUN 后立即恢复）",
                    f"TUN active confirmed; auto-paused {len(paused)} physical-NIC UDP block rule(s) (auto-restores when TUN stops)",
                ))
            else:
                with self.lock:
                    self._tun_pause_applied = True
            return True

    def restore_auto_paused_fw_rules(self, reason: str = "tun_off", allow_uac: bool = False):
        """关 TUN / 关闭联动 / 安全退出时调用：0 延迟立即恢复之前因 TUN 暂停的规则。"""
        with self.fw_lock:
            with self.lock:
                to_restore = list(self.auto_paused_fw_rules)
            if not to_restore:
                with self.lock:
                    self._tun_pause_applied = False
                return True
            if not allow_uac and not is_admin():
                return False
            ok, restored = set_firewall_rules_enabled(to_restore, True, allow_uac=allow_uac)
            if not ok:
                return False
            with self.lock:
                self.auto_paused_fw_rules = []
                self._tun_pause_applied = False
                self._save_config()
            if reason == "tun_off" and restored:
                self.add_fw_notice(_t(
                    f"检测到 TUN 已关闭，已立即恢复 {len(restored)} 条物理网卡 UDP 拦截规则",
                    f"TUN turned off; immediately restored {len(restored)} physical-NIC UDP block rule(s)",
                ))
            return True

    def set_auto_toggle_udp(self, enabled: bool, delay_ms: int | None = None):
        with self.lock:
            self.cfg["auto_toggle_udp_with_tun"] = bool(enabled)
            if delay_ms is not None:
                self.cfg["tun_udp_allow_delay_ms"] = max(500, min(15000, int(delay_ms)))
            self._save_config()
            tun_now = self.tun_active
            if enabled and tun_now:
                # 立即进入延迟确认窗口
                self._tun_up_since = time.monotonic()
                self._tun_pause_applied = False
            elif not enabled:
                self._tun_up_since = None

        if not enabled:
            self.restore_auto_paused_fw_rules(reason="toggle_off", allow_uac=True)
        return True

    def rebuild_pac(self, apply_registry=True):
        with self.lock:
            self.pac_version += 1
            proxy_str = f"PROXY {self.cfg['proxy_host']}:{self.cfg['proxy_port']};"
            fp = {d: 1 for d in self.rules["force_proxy"]}
            fd = {d: 1 for d in self.rules["force_direct"]}

            self.pac_script = (
                f'var PROXY = "{proxy_str}";\n'
                f"var FORCE_PROXY = {json.dumps(fp, separators=(',', ':'))};\n"
                f"var FORCE_DIRECT = {json.dumps(fd, separators=(',', ':'))};\n"
                f"var BF_M = {self.bf_m}, BF_K = {self.bf_k};\n"
                f'var BF_B64 = "{self.bf_b64}";\n'
                "var BF_BITS = (function(b64) {\n"
                '  var chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";\n'
                "  var lut = new Uint8Array(128);\n"
                "  for (var i = 0; i < 64; i++) lut[chars.charCodeAt(i)] = i;\n"
                "  var len = b64.length;\n"
                "  var pad = b64.charCodeAt(len - 1) === 61 ? (b64.charCodeAt(len - 2) === 61 ? 2 : 1) : 0;\n"
                "  var out = new Uint8Array((len * 3 / 4) - pad);\n"
                "  var p = 0;\n"
                "  for (var i = 0; i < len; i += 4) {\n"
                "    var n = (lut[b64.charCodeAt(i)] << 18) | (lut[b64.charCodeAt(i + 1)] << 12) | (lut[b64.charCodeAt(i + 2)] << 6) | lut[b64.charCodeAt(i + 3)];\n"
                "    out[p++] = (n >> 16) & 255;\n"
                "    if (p < out.length) out[p++] = (n >> 8) & 255;\n"
                "    if (p < out.length) out[p++] = n & 255;\n"
                "  }\n"
                "  return out;\n"
                "})(BF_B64);\n"
                "var LAN_RE = /^(127\\.|10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|169\\.254\\.)/;\n"
                "function bfHas(s) {\n"
                "  var h1 = 0x811c9dc5, h2 = 0x9e3779b1;\n"
                "  for (var i = 0; i < s.length; i++) {\n"
                "    var c = s.charCodeAt(i);\n"
                "    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;\n"
                "    h2 = Math.imul(h2 ^ c, 0x85ebca6b) >>> 0;\n"
                "  }\n"
                "  h2 = (h2 ^ (h2 >>> 16)) >>> 0;\n"
                "  for (var i = 0; i < BF_K; i++) {\n"
                "    var idx = ((h1 + Math.imul(i, h2)) >>> 0) % BF_M;\n"
                "    if ((BF_BITS[idx >> 3] & (1 << (idx & 7))) === 0) return false;\n"
                "  }\n"
                "  return true;\n"
                "}\n"
                "function inSet(h, set) {\n"
                "  if (set[h]) return true;\n"
                "  var idx = h.indexOf('.');\n"
                "  while (idx !== -1) {\n"
                "    h = h.slice(idx + 1);\n"
                "    if (set[h]) return true;\n"
                "    idx = h.indexOf('.');\n"
                "  }\n"
                "  return false;\n"
                "}\n"
                "function inChina(h) {\n"
                "  if (bfHas('=' + h) || bfHas(h)) return true;\n"
                "  var idx = h.indexOf('.');\n"
                "  while (idx !== -1) {\n"
                "    h = h.slice(idx + 1);\n"
                "    if (bfHas(h)) return true;\n"
                "    idx = h.indexOf('.');\n"
                "  }\n"
                "  return false;\n"
                "}\n"
                "function FindProxyForURL(url, host) {\n"
                "  if (!host) return 'DIRECT';\n"
                "  var h = host.toLowerCase();\n"
                "  if (h === 'localhost' || h.indexOf('.') === -1 || h.indexOf(':') !== -1 || LAN_RE.test(h) || h.endsWith('.local')) return 'DIRECT';\n"
                "  if (inSet(h, FORCE_PROXY)) return PROXY;\n"
                "  if (inSet(h, FORCE_DIRECT)) return 'DIRECT';\n"
                "  if (inChina(h)) return 'DIRECT';\n"
                "  return PROXY;\n"
                "}\n"
            )
            self.pac_size_kb = len(self.pac_script.encode("utf-8")) / 1024.0
            if apply_registry and self.current_mode == "PAC":
                set_system_pac(self.pac_url())

    def sync_mode(self, force_apply=False):
        with self.lock:
            if self.manual_paused:
                target = "PAUSED"
            elif self.tun_active:
                target = "TUN"
            else:
                target = "PAC"

            if target != self.current_mode or force_apply:
                self.current_mode = target
                if target == "PAC":
                    set_system_pac(self.pac_url())
                else:
                    clear_system_pac()

    def save_rules(self):
        with self.lock:
            RULES_PATH.write_text(json.dumps(self.rules, indent=2, ensure_ascii=False), encoding="utf-8")

    def add_rule(self, list_name: str, raw_domain: str):
        domain = normalize_domain(raw_domain)
        if not domain or list_name not in ("force_proxy", "force_direct"):
            return False, _t("无效的域名或规则类型", "Invalid domain or rule type")
        other = "force_direct" if list_name == "force_proxy" else "force_proxy"
        with self.lock:
            if domain in self.rules[other]:
                self.rules[other].remove(domain)
            if domain not in self.rules[list_name]:
                self.rules[list_name].insert(0, domain)
            self.save_rules()
            self.rebuild_pac(apply_registry=True)
        return True, domain

    def remove_rule(self, list_name: str, raw_domain: str):
        domain = normalize_domain(raw_domain)
        if list_name not in ("force_proxy", "force_direct"):
            return False
        with self.lock:
            if domain in self.rules[list_name]:
                self.rules[list_name].remove(domain)
                self.save_rules()
                self.rebuild_pac(apply_registry=True)
                return True
        return False

    def push_log(self, entry: dict):
        with self.lock:
            self.logs.append(entry)
            dead = []
            for q in self.subscribers:
                try:
                    q.put_nowait(entry)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self.subscribers.discard(q)

    def status_dict(self):
        with self.lock:
            auto_toggle = bool(self.cfg.get("auto_toggle_udp_with_tun", True))
            delay_ms = int(self.cfg.get("tun_udp_allow_delay_ms", 2500))
            pending_allow = (
                auto_toggle
                and self.tun_active
                and not self._tun_pause_applied
                and self._tun_up_since is not None
            )
            return {
                "mode": self.current_mode,
                "manual_paused": self.manual_paused,
                "tun_active": self.tun_active,
                "tun_interfaces": list(self.tun_interfaces),
                "connected_interfaces": list(self.connected_interfaces),
                "pac_version": self.pac_version,
                "pac_size_kb": round(self.pac_size_kb, 1),
                "pac_url": self.pac_url(),
                # 保持 "(未检测到日志)" 作为固定标识，由前端 ui/index.html 按所选语言渲染
                "log_file": os.path.basename(self.current_log_file) if self.current_log_file else "(未检测到日志)",
                "auto_toggle_udp_with_tun": auto_toggle,
                "tun_udp_allow_delay_ms": delay_ms,
                "udp_auto_paused": len(self.auto_paused_fw_rules) > 0,
                "auto_paused_fw_rules": list(self.auto_paused_fw_rules),
                "tun_udp_pending_allow": pending_allow,
                "auto_disable_tun_with_apps": bool(self.cfg.get("auto_disable_tun_with_apps", True)),
                "tun_conflict_apps": list(self.cfg.get("tun_conflict_apps", [])),
                "tun_conflict_nic_keywords": list(self.cfg.get("tun_conflict_nic_keywords", [])),
                "conflict_apps_running": list(self.conflict_apps_running),
                "conflict_app_active": len(self.conflict_apps_running) > 0,
                "conflict_tun_suspended": bool(self.conflict_tun_suspended),
            }


def tun_monitor_loop(state: HelperState):
    while not state.stop_event.is_set():
        with state.lock:
            keywords = [k.lower() for k in state.cfg.get("tun_keywords", [])]
            conflict_nic_kws = [k.lower() for k in state.cfg.get("tun_conflict_nic_keywords", [])]
            conflict_apps_cfg = list(state.cfg.get("tun_conflict_apps", []))
            auto_conflict_enabled = bool(state.cfg.get("auto_disable_tun_with_apps", True))
            v2_dir = state.cfg.get("v2rayn_dir", "")

        infos = get_connected_interface_infos()
        connected = [name for name, _ in infos]
        conflict_nics = [name for name, desc in infos if is_conflict_nic(name, desc, conflict_nic_kws)]
        tuns = [name for name, desc in infos if is_tun_interface(name, desc, keywords, conflict_nic_kws)]
        excluded_set = set(tuns) | set(conflict_nics)
        physical = [n for n in connected if n not in excluded_set]
        tun_now = len(tuns) > 0
        running_conflict_apps = list_running_conflict_apps(conflict_apps_cfg)

        nics_to_sync = []
        is_startup_sync = False
        need_restore_udp = False
        need_pause_udp = False

        now = time.monotonic()
        with state.lock:
            state.connected_interfaces = connected
            state.tun_interfaces = tuns
            state.conflict_interfaces = conflict_nics
            state.tun_active = tun_now
            state.conflict_apps_running = running_conflict_apps

            if not state._physical_baseline_ready:
                state._physical_baseline_ready = True
                # 启动首次即核对并补齐当前在线物理网卡，避免上次规则漏绑新网卡
                if physical:
                    nics_to_sync = list(physical)
                    is_startup_sync = True
            else:
                new_nics = [n for n in physical if n not in state._last_physical_interfaces]
                if new_nics:
                    sig = (
                        "|".join(sorted(n.lower() for n in new_nics))
                        + "::"
                        + "|".join(sorted(n.lower() for n in physical))
                    )
                    if sig != state._last_sync_sig or (now - state._last_sync_ts) > 6.0:
                        state._last_sync_sig = sig
                        state._last_sync_ts = now
                        nics_to_sync = new_nics

            state._last_physical_interfaces = set(physical)

            # 非对称延迟状态机：关 TUN 0 延迟立即恢复；开 TUN 延迟确认后再放行
            auto_toggle = bool(state.cfg.get("auto_toggle_udp_with_tun", True))
            delay_sec = int(state.cfg.get("tun_udp_allow_delay_ms", 2500)) / 1000.0

            if not tun_now:
                state._tun_up_since = None
                state._tun_pause_applied = False
                if state.auto_paused_fw_rules:
                    need_restore_udp = True
            elif auto_toggle:
                if state._tun_up_since is None:
                    state._tun_up_since = now
                if not state._tun_pause_applied and (now - state._tun_up_since) >= delay_sec:
                    need_pause_udp = True
            else:
                state._tun_up_since = None
                if state.auto_paused_fw_rules:
                    need_restore_udp = True

        # 1) 优先恢复被暂停的 UDP 拦截（关 TUN 0 延迟，最高优先级）
        if need_restore_udp:
            state.restore_auto_paused_fw_rules(reason="tun_off", allow_uac=False)

        # 2) 启动补齐或新物理网卡增量补建（保留离线物理网卡与原 Enabled 状态）
        if nics_to_sync:
            with state.fw_lock:
                added_rules, progs = sync_new_interfaces_to_existing_rules(
                    nics_to_sync, tuns + conflict_nics, keywords + conflict_nic_kws, allow_uac=False
                )
            if added_rules:
                nics_text = ", ".join(nics_to_sync)
                progs_text = ", ".join(sorted(set(progs)))
                if is_startup_sync:
                    msg = _t(
                        f"启动自检发现物理网卡 [{nics_text}] 未覆盖，已自动为 {progs_text} 补齐 UDP 防火墙规则",
                        f"Startup check found uncovered physical NIC(s) [{nics_text}]; updated UDP firewall rules for {progs_text}",
                    )
                else:
                    msg = _t(
                        f"检测到新物理网卡 [{nics_text}]，已自动为 {progs_text} 补建 UDP 防火墙规则",
                        f"Detected new physical NIC(s) [{nics_text}]; auto-updated UDP firewall rules for {progs_text}",
                    )
                state.add_fw_notice(msg)

        # 3) 开 TUN 稳定满延迟窗口后放行托管 UDP 拦截规则
        if need_pause_udp:
            state.pause_enabled_fw_rules_for_tun(allow_uac=False)

        # 4) 冲突程序（如加速器）联动：启动前为 TUN 则自动暂关，全部退出后恢复开启
        if auto_conflict_enabled:
            should_disable_tun = False
            should_restore_tun = False
            with state.lock:
                if running_conflict_apps:
                    if not state.conflict_tun_suspended and (now - state._last_conflict_action_ts) > 8.0:
                        should_disable_tun = True
                elif state.conflict_tun_suspended and (now - state._last_conflict_action_ts) > 5.0:
                    should_restore_tun = True

            if should_disable_tun:
                target_dir = v2_dir or detect_v2rayn_dir()
                is_tun_on = tun_now or (read_v2rayn_tun_enabled(target_dir) is True)
                if is_tun_on and target_dir:
                    ok, _ = set_v2rayn_tun_and_restart(target_dir, False)
                    if ok:
                        with state.lock:
                            state.conflict_tun_suspended = True
                            state._last_conflict_action_ts = time.monotonic()
                        app_text = ", ".join(running_conflict_apps)
                        state.add_fw_notice(_t(
                            f"检测到 {app_text} 启动，已自动关闭 v2rayN TUN 模式（退出后恢复）",
                            f"Detected {app_text}; auto-disabled v2rayN TUN mode (will restore on exit)",
                        ))
            elif should_restore_tun:
                target_dir = v2_dir or detect_v2rayn_dir()
                if target_dir:
                    ok, _ = set_v2rayn_tun_and_restart(target_dir, True)
                    if ok:
                        with state.lock:
                            state.conflict_tun_suspended = False
                            state._last_conflict_action_ts = time.monotonic()
                        state.add_fw_notice(_t(
                            "冲突程序已全部退出，已自动恢复开启 v2rayN TUN 模式",
                            "All conflict apps exited; auto-restored v2rayN TUN mode",
                        ))

        state.sync_mode()
        state.stop_event.wait(1.0)


def parse_log_line(line: str, is_error_log: bool = False):
    if is_error_log:
        m = ERROR_LOG_PATTERN.search(line)
        if not m:
            return None
        outbound = (m.group("outbound") or "default").strip()
        return {
            "time": m.group("time").split()[-1],
            "proto": m.group("proto").upper(),
            "host": m.group("host").strip("[]"),
            "port": m.group("port"),
            "inbound": "tun",
            "outbound": outbound,
        }

    m = LOG_PATTERN.search(line)
    if not m:
        return None
    host = m.group("host").strip("[]")
    proto = (m.group("proto") or "HTTP").upper()
    port = m.group("port") or ("443" if proto == "HTTPS" else "80")
    return {
        "time": m.group("time").split()[-1],
        "proto": proto,
        "host": host,
        "port": port,
        "inbound": (m.group("inbound") or "").strip(),
        "outbound": (m.group("outbound") or "").strip(),
    }


def find_latest_log_file(log_dir: str, prefix: str):
    if not log_dir or not os.path.isdir(log_dir):
        return ""
    files = glob.glob(os.path.join(log_dir, f"{prefix}*.txt"))
    return max(files) if files else ""


def log_tail_loop(state: HelperState):
    access_prefix = state.cfg["log_prefix"]
    error_prefix = "Verror_"
    current_path = ""
    current_is_error = False
    seen_cfg_ver = -1
    fh = None

    while not state.stop_event.is_set():
        want_error = state.tun_active
        prefix = error_prefix if want_error else access_prefix
        log_dir = state.resolve_log_dir()
        with state.lock:
            cfg_ver = state.config_version

        if cfg_ver != seen_cfg_ver:
            seen_cfg_ver = cfg_ver
            if fh:
                fh.close()
                fh = None
            current_path = ""
            with state.lock:
                state.current_log_file = ""

        latest = find_latest_log_file(log_dir, prefix)
        if latest and (latest != current_path or want_error != current_is_error):
            if fh:
                fh.close()
                fh = None
            current_path = latest
            current_is_error = want_error
            with state.lock:
                state.current_log_file = current_path
            try:
                fh = open(current_path, "r", encoding="utf-8", errors="ignore")
                for line in deque(fh, maxlen=100):
                    item = parse_log_line(line, is_error_log=current_is_error)
                    if item:
                        state.push_log(item)
            except OSError:
                fh = None

        if fh:
            try:
                cur_pos = fh.tell()
                size = os.path.getsize(current_path)
                if size > MAX_LOG_BYTES:
                    try:
                        with open(current_path, "r+", encoding="utf-8") as tf:
                            tf.truncate(0)
                        fh.seek(0)
                        size = 0
                    except OSError:
                        pass
                if size < cur_pos:
                    fh.seek(0)
                while True:
                    line = fh.readline()
                    if not line:
                        break
                    item = parse_log_line(line, is_error_log=current_is_error)
                    if item:
                        state.push_log(item)
            except OSError:
                fh.close()
                fh = None
                current_path = ""

        state.stop_event.wait(0.35)

    if fh:
        fh.close()


def make_handler(state: HelperState, server_ref: list, tray_ref: list):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send_json(self, obj, code=200):
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path

            if path == "/" or path == "/index.html":
                if not UI_INDEX_PATH.exists():
                    self.send_error(404, "ui/index.html not found")
                    return
                body = UI_INDEX_PATH.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/proxy.pac":
                with state.lock:
                    pac_bytes = state.pac_script.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ns-proxy-autoconfig; charset=utf-8")
                self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
                self.send_header("Content-Length", str(len(pac_bytes)))
                self.end_headers()
                self.wfile.write(pac_bytes)
                return

            if path == "/api/status":
                self._send_json(state.status_dict())
                return

            if path == "/api/config":
                self._send_json(state.config_dict())
                return

            if path == "/api/detect-v2rayn":
                d = detect_v2rayn_dir()
                self._send_json({"ok": bool(d), "dir": d})
                return

            if path == "/api/rules":
                with state.lock:
                    self._send_json({
                        "force_proxy": list(state.rules["force_proxy"]),
                        "force_direct": list(state.rules["force_direct"]),
                        "china_count": len(state.china_suffix) + len(state.china_full),
                    })
                return

            if path == "/api/firewall":
                with state.lock:
                    paused_set = {n.lower() for n in state.auto_paused_fw_rules}
                    auto_toggle = bool(state.cfg.get("auto_toggle_udp_with_tun", True))
                    delay_ms = int(state.cfg.get("tun_udp_allow_delay_ms", 2500))
                rules = list_firewall_rules()
                for r in rules:
                    r["auto_paused"] = (not r.get("enabled", True)) and ((r.get("name") or "").lower() in paused_set)
                self._send_json({
                    "is_admin": is_admin(),
                    "physical_interfaces": state.physical_interfaces(),
                    "rules": rules,
                    "notices": state.consume_fw_notices(),
                    "auto_toggle_udp_with_tun": auto_toggle,
                    "tun_udp_allow_delay_ms": delay_ms,
                    "udp_auto_paused": len(paused_set) > 0,
                    "auto_paused_fw_rules": list(state.auto_paused_fw_rules),
                    "detected_browsers": detect_browsers(),
                })
                return

            if path == "/api/processes":
                self._send_json({"processes": list_running_processes()})
                return

            if path == "/api/logs/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()

                q = queue.Queue(maxsize=200)
                with state.lock:
                    snapshot = list(state.logs)
                    state.subscribers.add(q)
                try:
                    for item in snapshot:
                        self.wfile.write(f"data: {json.dumps(item, ensure_ascii=False)}\n\n".encode("utf-8"))
                    self.wfile.flush()

                    while not state.stop_event.is_set():
                        try:
                            item = q.get(timeout=15)
                            self.wfile.write(f"data: {json.dumps(item, ensure_ascii=False)}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": ping\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                    pass
                finally:
                    with state.lock:
                        state.subscribers.discard(q)
                return

            self.send_error(404)

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            body = self._read_json()

            if path == "/api/config":
                ok, msg = state.update_v2rayn_dir(body.get("v2rayn_dir", ""))
                self._send_json({"ok": ok, "message": msg, "config": state.config_dict()}, 200 if ok else 400)
                return

            if path == "/api/rules":
                ok, msg = state.add_rule(body.get("list", ""), body.get("domain", ""))
                self._send_json({"ok": ok, "domain": msg, "pac_version": state.pac_version}, 200 if ok else 400)
                return

            if path == "/api/firewall":
                with state.fw_lock:
                    with state.lock:
                        should_create_paused = (
                            bool(state.cfg.get("auto_toggle_udp_with_tun", True))
                            and state.tun_active
                            and state._tun_pause_applied
                        )
                    ok, msg = add_firewall_rule(
                        body.get("program", ""),
                        body.get("interfaces", []),
                        enabled=not should_create_paused,
                    )
                    if ok:
                        if should_create_paused:
                            with state.lock:
                                if msg not in state.auto_paused_fw_rules:
                                    state.auto_paused_fw_rules.append(msg)
                                    state._save_config()
                        else:
                            state.remove_from_auto_paused(msg)
                self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
                return

            if path == "/api/firewall/auto-toggle":
                enabled = bool(body.get("enabled", True))
                delay_ms = body.get("delay_ms")
                state.set_auto_toggle_udp(enabled, delay_ms=delay_ms)
                self._send_json({"ok": True, "status": state.status_dict()})
                return

            if path == "/api/conflict-tun":
                enabled = body.get("enabled") if isinstance(body.get("enabled"), bool) else None
                apps = body.get("apps") if isinstance(body.get("apps"), list) else None
                nic_kws = body.get("nic_keywords") if isinstance(body.get("nic_keywords"), list) else None
                state.set_conflict_tun_config(enabled=enabled, apps=apps, nic_keywords=nic_kws)
                self._send_json({"ok": True, "status": state.status_dict(), "config": state.config_dict()})
                return

            if path == "/api/mode":
                with state.lock:
                    state.manual_paused = bool(body.get("paused", False))
                state.sync_mode(force_apply=True)
                self._send_json(state.status_dict())
                return

            if path == "/api/shutdown":
                self._send_json({"ok": True})
                threading.Thread(
                    target=lambda: (time.sleep(0.2), shutdown_all(state, server_ref[0], tray_ref[0])),
                    daemon=True,
                ).start()
                return

            self.send_error(404)

        def do_PUT(self):
            path = urllib.parse.urlparse(self.path).path
            body = self._read_json()

            if path == "/api/firewall":
                name = body.get("name", "")
                enabled = bool(body.get("enabled", True))
                with state.fw_lock:
                    ok, msg = toggle_firewall_rule(name, enabled)
                    if ok:
                        # 手动操作后移出自动暂停列表，尊重用户手动意图
                        state.remove_from_auto_paused(name)
                self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
                return

            self.send_error(404)

        def do_DELETE(self):
            path = urllib.parse.urlparse(self.path).path
            body = self._read_json()

            if path == "/api/rules":
                ok = state.remove_rule(body.get("list", ""), body.get("domain", ""))
                self._send_json({"ok": ok, "pac_version": state.pac_version})
                return

            if path == "/api/firewall":
                name = body.get("name", "")
                with state.fw_lock:
                    ok, msg = delete_firewall_rule(name)
                    if ok:
                        state.remove_from_auto_paused(name)
                self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
                return

            self.send_error(404)

    return Handler


def create_tray_image():
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.ellipse((4, 4, 60, 60), fill=(15, 23, 42, 255), outline=(56, 189, 248, 255), width=4)
    draw.polygon([(20, 22), (32, 46), (44, 22)], outline=(34, 197, 94, 255), width=4)
    return img


def shutdown_all(state: HelperState, httpd, tray_icon=None):
    if state.stop_event.is_set():
        return
    state.stop_event.set()
    # 安全退出前若规则处于 TUN 自动放行状态，先恢复拦截，避免关 TUN 后裸奔
    try:
        state.restore_auto_paused_fw_rules(reason="shutdown", allow_uac=False)
    except Exception:
        pass
    clear_system_pac()
    if httpd:
        threading.Thread(target=httpd.shutdown, daemon=True).start()
    if tray_icon:
        tray_icon.stop()


class QuietHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionAbortedError, ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def open_in_browser(url: str):
    candidates = [
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), r"Google\Chrome\Application\chrome.exe"),
        os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), r"Google\Chrome\Application\chrome.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Google\Chrome\Application\chrome.exe"),
    ]
    for chrome in candidates:
        if chrome and os.path.isfile(chrome):
            try:
                subprocess.Popen([chrome, url], close_fds=True)
                return
            except Exception:
                pass
    webbrowser.open(url)


def main():
    if relaunch_as_admin():
        return

    mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "Global\\v2helper_single_instance")
    if ctypes.windll.kernel32.GetLastError() == 183:
        open_in_browser("http://127.0.0.1:18080/")
        return

    state = HelperState()
    atexit.register(clear_system_pac)
    atexit.register(lambda: state.restore_auto_paused_fw_rules(reason="atexit", allow_uac=False))

    server_ref = [None]
    tray_ref = [None]
    httpd = QuietHTTPServer(
        (state.cfg["listen_host"], state.cfg["listen_port"]),
        make_handler(state, server_ref, tray_ref),
    )
    httpd.daemon_threads = True
    server_ref[0] = httpd

    def on_signal(signum, frame):
        shutdown_all(state, httpd, tray_ref[0])

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    threading.Thread(target=tun_monitor_loop, args=(state,), daemon=True).start()
    threading.Thread(target=log_tail_loop, args=(state,), daemon=True).start()
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    if state.cfg.get("open_browser_on_start", False):
        threading.Timer(0.6, lambda: open_in_browser(state.ui_url())).start()

    def on_open(icon, item):
        open_in_browser(state.ui_url())

    def on_toggle_pause(icon, item):
        with state.lock:
            state.manual_paused = not state.manual_paused
        state.sync_mode(force_apply=True)

    def on_exit(icon, item):
        shutdown_all(state, httpd, icon)

    def on_toggle_tun(icon, item):
        def _worker():
            if not _v2_op_lock.acquire(blocking=False):
                return
            try:
                with state.lock:
                    v2_dir = state.cfg.get("v2rayn_dir", "") or detect_v2rayn_dir()
                    target_tun = not state.tun_active
                if not v2_dir:
                    return
                ok, _ = set_v2rayn_tun_and_restart(v2_dir, target_tun)
                if ok:
                    with state.lock:
                        state.conflict_tun_suspended = False
                        state._last_conflict_action_ts = time.monotonic()
            finally:
                _v2_op_lock.release()
        threading.Thread(target=_worker, daemon=True).start()

    def make_node_click(idx_id: str, sub_id: str):
        def _on_click(icon, item):
            def _worker():
                if not _v2_op_lock.acquire(blocking=False):
                    return
                try:
                    with state.lock:
                        v2_dir = state.cfg.get("v2rayn_dir", "") or detect_v2rayn_dir()
                    if not v2_dir:
                        return
                    switch_v2rayn_node_and_restart(v2_dir, idx_id, sub_id)
                finally:
                    _v2_op_lock.release()
            threading.Thread(target=_worker, daemon=True).start()
        return _on_click

    def make_routing_click(routing_id: str):
        def _on_click(icon, item):
            def _worker():
                if not _v2_op_lock.acquire(blocking=False):
                    return
                try:
                    with state.lock:
                        v2_dir = state.cfg.get("v2rayn_dir", "") or detect_v2rayn_dir()
                    if not v2_dir:
                        return
                    ok, _ = switch_v2rayn_routing_and_restart(v2_dir, routing_id)
                    if ok:
                        with state.lock:
                            state._last_conflict_action_ts = time.monotonic()
                finally:
                    _v2_op_lock.release()
            threading.Thread(target=_worker, daemon=True).start()
        return _on_click

    def build_main_menu_items():
        with state.lock:
            v2_dir = state.cfg.get("v2rayn_dir", "") or detect_v2rayn_dir()
            tun_on = state.tun_active
            paused = state.manual_paused

        current_id, nodes = list_v2rayn_nodes(v2_dir)
        items = []
        if not nodes:
            items.append(pystray.MenuItem(_t("未检测到节点", "No nodes found"), None, enabled=False))
        else:
            groups = {}
            for n in nodes:
                gname = n["sub_remarks"] or _t("默认分组", "Default")
                groups.setdefault(gname, []).append(n)

            if len(groups) <= 1 or len(nodes) <= 25:
                for n in nodes[:40]:
                    items.append(
                        pystray.MenuItem(
                            n["remarks"],
                            make_node_click(n["indexId"], n["subid"]),
                            checked=(lambda item, nid=n["indexId"], cid=current_id: nid == cid),
                            radio=True,
                        )
                    )
            else:
                for gname, gnodes in groups.items():
                    items.append(
                        pystray.MenuItem(
                            gname,
                            pystray.Menu(*[
                                pystray.MenuItem(
                                    n["remarks"],
                                    make_node_click(n["indexId"], n["subid"]),
                                    checked=(lambda item, nid=n["indexId"], cid=current_id: nid == cid),
                                    radio=True,
                                )
                                for n in gnodes[:40]
                            ]),
                        )
                    )

        cur_routing_id, routings = list_v2rayn_routings(v2_dir)
        active_routing = next((r for r in routings if r["id"] == cur_routing_id), None)
        routing_title = (
            f"{_t('路由规则', 'Routing')}: {active_routing['remarks']}"
            if active_routing
            else _t("路由规则", "Routing")
        )
        if not routings:
            routing_sub_items = [pystray.MenuItem(_t("未检测到路由规则", "No routing rules found"), None, enabled=False)]
        else:
            routing_sub_items = [
                pystray.MenuItem(
                    r["remarks"],
                    make_routing_click(r["id"]),
                    checked=(lambda item, rid=r["id"], cid=cur_routing_id: rid == cid),
                    radio=True,
                )
                for r in routings
            ]

        items.extend([
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(routing_title, pystray.Menu(*routing_sub_items)),
            pystray.MenuItem(
                _t("关闭 TUN 模式", "Disable TUN Mode") if tun_on else _t("开启 TUN 模式", "Enable TUN Mode"),
                on_toggle_tun,
            ),
            pystray.MenuItem(
                _t("恢复自动 PAC", "Resume Auto PAC") if paused else _t("暂停 PAC", "Pause PAC"),
                on_toggle_pause,
            ),
            pystray.MenuItem(_t("打开控制台", "Open Console"), on_open, default=True),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(_t("安全退出", "Safe Exit"), on_exit),
        ])
        return items

    menu = pystray.Menu(build_main_menu_items)
    icon = pystray.Icon("v2helper", create_tray_image(), "v2helper", menu)
    tray_ref[0] = icon

    try:
        icon.run()
    finally:
        shutdown_all(state, httpd, None)
        clear_system_pac()


if __name__ == "__main__":
    main()
