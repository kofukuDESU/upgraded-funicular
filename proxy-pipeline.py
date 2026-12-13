#!/usr/bin/env python3
"""Proxy config scanner — Iran-only reachability edition.
Pipeline
1 = Source   : fetch subscription URLs (sub_links.txt) and/or a local config file
2 = Iran     : check-host.net reachability gate only (no endpoint, no egress,
               no speed test)
Rules
* A config PASSES if its server address:port is reachable from Iran according
  to check-host.net (mode/rule configurable).
* No Xray sessions, no proxy transport, no egress checks, no speed probes.
* Remarks are left untouched.
Plain proxies: socks5://, socks4://, socks4a://, http://, https:// (host:port
required, optional user:pass@). Only address:port reachability is checked.
sub_links.txt: http(s) lines are auto-classified (explicit port + no path => proxy,
otherwise subscription). Force with 'proxy:<uri>' / 'sub:<url>' line prefixes.
Opaque schemes (ssr, hysteria, hy, tuic, wireguard, wg, anytls) are retained in
all.txt but not gated (no address:port to probe).
Output (./ALIVE and ./logs)
all.txt / working.txt
logs/endpoint_checks.txt, endpoint_live.jsonl, parse_failed.txt, failed.txt,
fatal.txt, summary.json
Exit status 2: partial scan, zero results, or otherwise non-publishable scan.
Requires: Python 3.10+, requests.
"""
from __future__ import annotations
import argparse, base64, hashlib, io, ipaddress, json, math, os, re
import sys, tempfile, threading, time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
from contextlib import ExitStack, redirect_stdout
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit
try:
    import requests
except ImportError as exc:
    raise SystemExit("requests is required: pip install requests") from exc

SCRIPT_DIR = Path(__file__).resolve().parent
LINKS_FILE = SCRIPT_DIR / "sub_links.txt"
ALIVE_DIR = Path("ALIVE")
LOG_DIR = Path("logs")
FETCH_TIMEOUT = (5, 20)
FETCH_WORKERS = 8
MAX_SUB_BYTES = 50_000_000
FETCH_PROXIES: dict | None = None
BROWSER_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36")
HEADERS = {"User-Agent": BROWSER_UA}
STRICT_PARAMS = False
STEP_SOURCE, STEP_ENDPOINT = 1, 2
IS_TTY = sys.stdout.isatty()
IN_CI = bool(os.environ.get("GITHUB_ACTIONS") or os.environ.get("CI"))
STOP = threading.Event()
DEADLINE: float | None = None
SUMMARY: dict = {}
LAST_PARSE_ERROR = ""
MAX_DECODE_LAYERS = 3

# ---- Iran check-host configuration ----
CHECKHOST_API = "https://check-host.net"
CH_MIN_INTERVAL = 1.1
CH_POLL_SECONDS = 2.0
CH_RESULT_TIMEOUT = 60.0
CH_HTTP_TIMEOUT = (5, 20)
CH_MAX_INFLIGHT = 3
CH_API_ATTEMPTS = 6
IRAN_MODE = "tcp"          # off | ping | tcp | ping+tcp
IRAN_RULE = "majority"     # any | majority | all
IRAN_MIN_OK = 3
IRAN_NODES: list[str] = []
_CH_RATE_LOCK = threading.Lock()
_CH_LAST = 0.0
_CH_INFLIGHT = threading.BoundedSemaphore(CH_MAX_INFLIGHT)
_CH_CACHE: dict = {}
_CH_CACHE_LOCK = threading.Lock()
_CH_STATS: Counter = Counter()
_CH_TLS = threading.local()

def ensure_dirs() -> None:
    ALIVE_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)

def log(msg: str) -> None:
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)

def deadline_exceeded() -> bool:
    return DEADLINE is not None and time.monotonic() >= DEADLINE

class TaskSkipped(Exception):
    pass

def _check_stop() -> None:
    if STOP.is_set() or deadline_exceeded():
        raise TaskSkipped()

def _uri_id(uri: str) -> str:
    return hashlib.sha256(uri.encode("utf-8")).hexdigest()[:16]

def _sha(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()

def _classify_line(line: str) -> tuple[str, str]:  # ported: force prefixes + testable classification
    """Return (bucket, value): 'link' (inline proxy) or 'url' (subscription);
    value strips any proxy:/sub: force prefix."""
    low = line.lower()
    if low.startswith("proxy:"):
        return "link", line[6:].strip()
    if low.startswith("sub:"):
        return "url", line[4:].strip()
    m = CONFIG_RE.search(line)
    # an http proxy nested inside a subscription URL's query is not an inline link
    inline = bool(m) and (m.start() == 0 or not m.group(0).lower().startswith("http"))
    return ("link" if inline else "url"), line

def load_urls() -> tuple[list[str], list[str]]:
    if not LINKS_FILE.exists():
        raise FileNotFoundError(f"Links file not found: {LINKS_FILE}")
    urls, links, seen = [], [], set()
    for raw in LINKS_FILE.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line in seen:
            continue
        seen.add(line)
        bucket, value = _classify_line(line)  # ported: proxy:/sub: escape hatches
        (links if bucket == "link" else urls).append(value)
    return urls, links

def b64decode_lenient(data: str) -> bytes:
    data = "".join(data.split())
    if not re.fullmatch(r"[A-Za-z0-9+/_-]*={0,2}", data):
        raise ValueError("invalid base64 alphabet")
    data = data.rstrip("=")
    return base64.b64decode(data + "=" * (-len(data) % 4), altchars=b"-_", validate=True)

def normalize_to_text(raw: str) -> str:
    def decode_layers(value: str) -> str:
        text = value.strip().lstrip("\ufeff")
        for _ in range(MAX_DECODE_LAYERS):
            if CONFIG_RE.search(text):
                return text
            try:
                nxt = b64decode_lenient(text).decode("utf-8-sig")
            except (ValueError, UnicodeError):
                break
            if nxt == text or len(nxt) > MAX_SUB_BYTES:
                break
            text = nxt
        return text if CONFIG_RE.search(text) else value
    text = decode_layers(raw)
    return "\n".join(decode_layers(line) for line in text.splitlines())

_GLUE = ".,;:!?'\""
_CLOSERS = ")]}"

def sanitize_uri(raw: str) -> str:
    uri = raw.strip().strip("\u200b")
    if not uri:
        return uri
    head, sep, frag = uri.partition("#")
    frag = frag.strip()
    def rebuild(h: str) -> str:
        return h + ("#" + frag if sep else "")
    if parse_config(rebuild(head)) is not None:
        return rebuild(head)
    h = head
    while h and (h[-1] in _GLUE or h[-1] in _CLOSERS):
        h = h[:-1]
        if parse_config(rebuild(h)) is not None:
            return rebuild(h)
    return rebuild(head.rstrip(_GLUE + _CLOSERS))

def repair_uri(uri: str) -> str:  # ported: ss:// links that are really vmess/vless
    head, sep, frag = uri.partition("#")
    head = head.replace("&amp;", "&")
    if head[:5].lower() == "ss://":
        body = head[5:]
        if re.match(r"[0-9a-fA-F-]{36}@", body) and "encryption=" in body:
            head = "vless://" + body
        elif body.startswith(("eyJ", "ew")) and _vmess_json(body.split("?")[0]):
            head = "vmess://" + body
    return head + sep + frag

def extract_configs(text: str) -> list[str]:
    out = []
    for m in CONFIG_RE.finditer(text):
        uri = sanitize_uri(repair_uri(m.group(0)))
        if uri:
            out.append(uri)
    return out

def clean_inline(line: str) -> list[str]:
    """Inline links from sub_links.txt: repair, and pull links out of surrounding text."""
    uri = repair_uri(line)
    return [uri] if parse_config(uri) else extract_configs(line) or [line]

def fetch_once(url: str) -> tuple[bool, str]:
    try:
        with requests.get(url, headers=HEADERS, proxies=FETCH_PROXIES,
                          timeout=FETCH_TIMEOUT, stream=True) as r:
            r.raise_for_status()
            chunks, size = [], 0
            for chunk in r.iter_content(65536):
                size += len(chunk)
                if size > MAX_SUB_BYTES:
                    raise ValueError(f"subscription exceeds {MAX_SUB_BYTES:,}-byte size cap (received {size:,} bytes)")
                chunks.append(chunk)
            text = b"".join(chunks).decode("utf-8-sig").strip()
            return (True, text) if text else (False, "Empty response")
    except requests.HTTPError as e:
        return False, f"HTTPError: HTTP {e.response.status_code}" if e.response is not None else "HTTPError"
    except UnicodeError as e:
        return False, f"{type(e).__name__}: response is not UTF-8 (byte {e.start})"
    except requests.RequestException as e:
        return False, f"{type(e).__name__}: request failed (URL redacted)"
    except ValueError as e:
        return False, (f"ValueError: {e}" if str(e).startswith("subscription exceeds ")
                       else "ValueError: invalid request or response (details redacted)")
    except Exception as e:
        return False, type(e).__name__

CONFIG_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])(?:vmess|vless|trojan|ssr|ss|hysteria2|hysteria|hy2|hy|tuic5|tuic"
    r"|wireguard|wg|anytls|socks5h|socks5|socks4a|socks4|socks)://[^\s\"'<>`]+"
    # http/https count as proxies only with an explicit port and no path, so
    # ordinary web links and subscription URLs are not picked up.
    r"|(?<![A-Za-z0-9+.=/-])https?://(?:[^\s/@?#\"'<>`]+@)?(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)"
    r":[0-9]{1,5}/?(?:\?(?:(?:allowInsecure|insecure|sni|pcs|vcn)=[A-Za-z0-9._,-]*&?)+)?"
    r"(?:#[^\s\"'<>`]*)?(?![A-Za-z0-9/?&=%:@_-])",
    re.IGNORECASE,
)
SOCKS5_SCHEMES = {"socks", "socks5", "socks5h"}
SOCKS4_SCHEMES = {"socks4", "socks4a"}
HTTP_SCHEMES = {"http", "https"}
PLAIN_PROXY_SCHEMES = SOCKS5_SCHEMES | SOCKS4_SCHEMES | HTTP_SCHEMES
TESTABLE_SCHEMES = {"vmess", "vless", "trojan", "ss", "hy2", "hysteria2"} | PLAIN_PROXY_SCHEMES
SUPPORTED_SCHEMES = TESTABLE_SCHEMES | {"ssr", "hysteria", "hy", "tuic", "tuic5",
                                       "wireguard", "wg", "anytls"}
CONNECTION_PARAMS = {
    "type", "security", "sni", "host", "path", "fp", "alpn", "flow", "servicename",
    "pbk", "sid", "spx", "headertype", "mode", "authority", "extra", "encryption",
    "allowinsecure", "aid", "scy", "obfs", "obfs-password", "plugin", "tls", "pcs", "vcn",
}
PARAM_ALIASES = {
    "publickey": "pbk", "public_key": "pbk", "pubkey": "pbk",
    "shortid": "sid", "short_id": "sid", "spiderx": "spx", "spider_x": "spx",
    "servername": "sni", "server_name": "sni", "peer": "sni", "fingerprint": "fp",
    "obfsparam": "host", "obfs_param": "host", "obfs-host": "host",
    "alterid": "aid", "alter_id": "aid",
    "service_name": "servicename",
    "header_type": "headertype", "network": "type",
    "allow_insecure": "allowinsecure", "insecure": "allowinsecure",
    "obfs_password": "obfs-password",
    "pinsha256": "pcs", "pinnedpeercertsha256": "pcs", "verifypeercertbyname": "vcn",
}
REMARK_PARAMS = {"remark", "remarks", "ps", "name", "alias", "label"}
IGNORED_PARAMS = {"tag", "group", "desc", "des", "description", "title", "note", "provider",
                  "uot", "tfo", "mld", "ed", "eh", "up", "down", "udp", "ip", "ipv6", "dns"}

def _q(params: dict, key: str, default: str = "") -> str:
    v = params.get(key)
    return v if isinstance(v, str) and v != "" else default

def _safe_int(value, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    text = str(value).strip()
    return int(text) if re.fullmatch(r"[0-9]{1,10}", text) else default

def _truth(value) -> bool:
    return str(value).lower() in ("1", "true", "yes")

def _as_str(value) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ",".join(_as_str(v) for v in value)
    return str(value)

def clean_pins(value) -> str:
    """Comma-separated SHA-256 hex digests; malformed entries are discarded."""
    pins = (re.sub(r"[:\s-]", "", v).lower() for v in _as_str(value).split(","))
    return ",".join(v for v in pins if re.fullmatch(r"[0-9a-f]{64}", v))

def normalize_params(raw: dict) -> tuple[dict, set[str]]:
    params, dropped = {}, set()
    for key, values in raw.items():
        lk = key.strip().lower()
        if not lk or not values or lk in REMARK_PARAMS:
            continue
        canon = PARAM_ALIASES.get(lk, lk)
        if canon in IGNORED_PARAMS:
            dropped.add(lk); continue
        if canon not in CONNECTION_PARAMS:
            if STRICT_PARAMS:
                raise ValueError(f"UNSUPPORTED_QUERY_FIELD:{lk}")
            dropped.add(lk); continue
        for value in values:
            if canon in params:
                if canon == "alpn":
                    params[canon] = params[canon] + "," + value
                else:
                    dropped.add(lk + "(dup)")
                continue
            params[canon] = value
    return params, dropped

def _vmess_json(payload: str) -> dict | None:
    text = unquote(payload)
    for _ in range(MAX_DECODE_LAYERS):
        try:
            text = b64decode_lenient(text).decode("utf-8-sig").strip().strip("\x00").strip()
        except (ValueError, UnicodeError):
            return None
        try:
            data = json.loads(text)
        except ValueError:
            continue
        return data if isinstance(data, dict) else None
    return None

def parse_vmess(uri: str) -> dict | None:
    body, _, fragment = uri.split("://", 1)[1].partition("#")
    payload, _, query = body.partition("?")
    data = _vmess_json(payload)
    if data is not None:
        network = str(data.get("net") or "tcp")
        alpn = data.get("alpn") or ""
        if isinstance(alpn, list):
            alpn = ",".join(str(a) for a in alpn)
        tls_raw = data.get("tls")
        t = str(tls_raw).strip().lower()
        tls = t if t in ("tls", "reality") else ("tls" if _truth(tls_raw) else "")
        known = {"v","ps","add","address","port","id","aid","scy","net","type","host","path",
                 "tls","sni","alpn","fp","servicename","mode","authority",
                 "allowinsecure","pbk","sid","spx","extra","pcs","vcn"}
        dropped = {k.lower() for k in data} - known
        return {"protocol": "vmess",
                "address": _as_str(data.get("add") or data.get("address")),
                "port": _safe_int(data.get("port")), "uuid": _as_str(data.get("id")),
                "alterId": _safe_int(data.get("aid")), "security": _as_str(data.get("scy") or "auto"),
                "network": network, "headerType": _as_str(data.get("type")),
                "host": _as_str(data.get("host")), "path": _as_str(data.get("path") or "/"),
                "tls": tls, "sni": _as_str(data.get("sni")), "alpn": alpn, "fp": _as_str(data.get("fp")),
                "remark": unquote(fragment) if fragment else _as_str(data.get("ps")),
                "serviceName": _as_str(data.get("serviceName") or data.get("servicename")
                                       or (data.get("path") if network.lower() == "grpc" else "")),
                "mode": _as_str(data.get("mode") or ("multi" if network.lower() == "grpc"
                                                     and data.get("type") == "multi" else "")),
                "authority": _as_str(data.get("authority")),
                "allowInsecure": _truth(data.get("allowInsecure") or data.get("allowinsecure")
                                        or data.get("insecure")),
                "pcs": clean_pins(data.get("pcs")), "vcn": _as_str(data.get("vcn")),
                "pbk": _as_str(data.get("pbk")), "sid": _as_str(data.get("sid")),
                "spx": _as_str(data.get("spx")), "extra": data.get("extra"),
                "_dropped": dropped}
    if "@" in payload:
        p = parse_url_style(uri, "vmess")
        if p:
            p["security"] = _q(p["_params"], "scy", "auto")
            p["alterId"] = _safe_int(_q(p["_params"], "aid", "0"))
        return p
    try:
        decoded = b64decode_lenient(unquote(payload)).decode("utf-8")
        cipher_id, hostport = decoded.rsplit("@", 1)
        method, uuid = cipher_id.split(":", 1)
        address, port = _split_host_port(hostport.rstrip("/"))
    except (ValueError, UnicodeError):
        return None
    params, dropped = normalize_params(parse_qs(query, keep_blank_values=True))
    obfs = _q(params, "obfs", "none").lower()
    network = {"websocket": "ws", "ws": "ws", "http": "h2", "h2": "h2",
               "grpc": "grpc", "none": "tcp"}.get(obfs, obfs)
    tls = "tls" if _truth(_q(params, "tls", "0")) else ""
    return {"protocol": "vmess", "address": address, "port": port, "uuid": uuid,
            "alterId": _safe_int(_q(params, "aid", "0")), "security": method or "auto",
            "network": network, "tls": tls, "host": _q(params, "host"),
            "path": _q(params, "path", "/"), "serviceName": _q(params, "servicename"),
            "sni": _q(params, "sni"), "alpn": _q(params, "alpn"), "fp": _q(params, "fp"),
            "allowInsecure": _truth(_q(params, "allowinsecure")),
            "pcs": clean_pins(_q(params, "pcs")), "vcn": _q(params, "vcn"),
            "remark": unquote(fragment) if fragment else _q(params, "remarks"),
            "_params": params, "_dropped": dropped}

def parse_url_style(uri: str, protocol: str) -> dict | None:
    try:
        p = urlsplit(uri)
        port = p.port if p.port is not None else (443 if protocol in ("hy2", "hysteria2") else 0)
    except ValueError:
        return None
    params, dropped = normalize_params(parse_qs(p.query, keep_blank_values=True))
    userinfo = p.netloc.rpartition("@")[0] if "@" in p.netloc else ""
    default_tls = "tls" if protocol in ("trojan", "hy2", "hysteria2") else ""
    security = _q(params, "security", "")
    if not security:
        security = "tls" if _truth(_q(params, "tls", "0")) else default_tls
    result = {
        "protocol": protocol, "uuid": unquote(userinfo), "address": p.hostname or "",
        "port": port, "remark": unquote(p.fragment),
        "network": _q(params, "type", "tcp") or "tcp", "tls": security,
        "sni": _q(params, "sni"), "host": _q(params, "host"),
        "path": _q(params, "path", "/") or "/", "fp": _q(params, "fp"),
        "alpn": _q(params, "alpn"), "flow": _q(params, "flow"),
        "serviceName": _q(params, "servicename"), "pbk": _q(params, "pbk"),
        "sid": _q(params, "sid"), "spx": _q(params, "spx"),
        "headerType": _q(params, "headertype"), "mode": _q(params, "mode"),
        "authority": _q(params, "authority"), "extra": _q(params, "extra"),
        "encryption": _q(params, "encryption", "none"),
        "allowInsecure": _truth(_q(params, "allowinsecure", "0")),
        "pcs": clean_pins(_q(params, "pcs")), "vcn": _q(params, "vcn"),
        "obfs": _q(params, "obfs"), "obfsPassword": _q(params, "obfs-password"),
        "_params": params, "_dropped": dropped,
    }
    if protocol in ("hy2", "hysteria2"):
        result["network"] = "hysteria"
    if protocol in PLAIN_PROXY_SCHEMES:
        result["username"] = unquote(p.username or "")
        result["password"] = unquote(p.password or "")
    if protocol in HTTP_SCHEMES:
        if p.path not in ("", "/"):
            return None  # a web page, not a proxy
        result["network"] = "tcp"
        result["tls"] = "tls" if protocol == "https" else ""
    return result

def _split_host_port(s: str) -> tuple[str, int]:
    s = s.strip()
    if s.startswith("["):
        host, sep, rest = s[1:].partition("]")
        if not sep or not rest.startswith(":"):
            raise ValueError("invalid bracketed host")
        ipaddress.IPv6Address(host)
        port = rest[1:]
    else:
        host, port = s.rsplit(":", 1)
        if ":" in host:
            raise ValueError("IPv6 URI host requires brackets")
    n = _safe_int(port)
    if not _valid_host(host) or not 1 <= n <= 65535:
        raise ValueError("invalid host or port")
    return host, n

def parse_ss(uri: str) -> dict | None:
    try:
        body = uri[len("ss://"):].split("#", 1)[0]
        remark = unquote(uri.partition("#")[2])
        if "?" in body:
            body, query = body.split("?", 1)
            params, dropped = normalize_params(parse_qs(query, keep_blank_values=True))
        else:
            params, dropped = {}, set()
        base = {"protocol": "ss", "remark": remark, "_params": params, "_dropped": dropped,
                "plugin": _q(params, "plugin", ""), "obfs": _q(params, "obfs"),
                "network": _q(params, "type", "tcp") or "tcp", "tls": _q(params, "security", ""),
                "sni": _q(params, "sni", ""), "host": _q(params, "host", ""),
                "path": _q(params, "path", "") or "/", "fp": _q(params, "fp", ""),
                "alpn": _q(params, "alpn", ""),
                "allowInsecure": _truth(_q(params, "allowinsecure", "0")),
                "pcs": clean_pins(_q(params, "pcs")), "vcn": _q(params, "vcn"),
                "serviceName": _q(params, "servicename"), "mode": _q(params, "mode"),
                "extra": _q(params, "extra")}
        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            hostport = hostport.split("/", 1)[0]
            userinfo = unquote(userinfo)
            if ":" in userinfo:
                method, password = userinfo.split(":", 1)
            else:
                decoded = b64decode_lenient(userinfo).decode("utf-8")
                if ":" not in decoded:
                    return None
                method, password = decoded.split(":", 1)
        else:
            decoded = b64decode_lenient(unquote(body)).decode("utf-8")
            method_pass, hostport = decoded.rsplit("@", 1)
            hostport = hostport.split("/", 1)[0]
            method, password = method_pass.split(":", 1)
        address, port = _split_host_port(hostport)
        if not address or not method or not (0 < port < 65536):
            return None
        return {**base, "address": address, "port": port, "method": method, "password": password}
    except Exception:
        return None

def _valid_host(value) -> bool:
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        return False
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        try:
            host = value.rstrip(".").encode("idna").decode("ascii")
        except UnicodeError:
            return False
        return len(host) <= 253 and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
            for part in host.split("."))

def parse_config(uri: str) -> dict | None:
    global LAST_PARSE_ERROR
    LAST_PARSE_ERROR = ""
    uri = uri.strip()
    scheme, sep, body = uri.partition("://")
    scheme = scheme.lower()
    if not sep or not body or scheme not in SUPPORTED_SCHEMES:
        LAST_PARSE_ERROR = "UNSUPPORTED_SCHEME"
        return None
    if scheme not in TESTABLE_SCHEMES:
        return {"protocol": scheme, "remark": unquote(uri.partition("#")[2]), "_opaque": True}
    try:
        if scheme == "vmess":
            p = parse_vmess(uri)
        elif scheme == "ss":
            p = parse_ss(uri)
        else:
            p = parse_url_style(uri, scheme)
        if not p or not _valid_host(p.get("address")) or not 1 <= p.get("port", 0) <= 65535:
            if scheme in ("hy2", "hysteria2"):
                return {"protocol": scheme, "remark": unquote(uri.partition("#")[2]), "_opaque": True}
            LAST_PARSE_ERROR = ("UNPARSEABLE_PAYLOAD" if p is None
                                else "INVALID_HOST" if not _valid_host(p.get("address"))
                                else "INVALID_PORT")
            return None
        if scheme in ("vmess", "vless", "trojan"):
            if not isinstance(p.get("uuid"), str) or not p.get("uuid"):
                LAST_PARSE_ERROR = "MISSING_AUTH"
                return None
        p["address"] = p["address"].strip("[]")
        return p
    except (TypeError, ValueError, UnicodeError, AttributeError, OverflowError) as e:
        LAST_PARSE_ERROR = str(e)[:120] or type(e).__name__
        return None

def fingerprint(p: dict, uri: str = "") -> tuple:
    if p.get("_opaque"):
        return ("opaque", uri.partition("#")[0])
    auth = _as_str(p.get("uuid") or p.get("password") or "")
    return (
        _as_str(p.get("protocol", "")), _as_str(p.get("address") or "").lower(),
        _as_str(p.get("port") or ""), _sha(auth)[:16] if auth else "",
        _as_str(p.get("network") or "tcp").lower(), _as_str(p.get("tls") or "none").lower(),
        _as_str(p.get("sni") or "").lower(), _as_str(p.get("host") or "").lower(),
        _as_str(p.get("path") or ""), _as_str(p.get("serviceName") or ""),
        _as_str(p.get("method") or ""), _as_str(p.get("alterId") or 0),
        _as_str(p.get("security") or ""), _as_str(p.get("flow") or ""),
        _as_str(p.get("encryption") or ""), _as_str(p.get("headerType") or ""),
        _as_str(p.get("mode") or ""), _as_str(p.get("authority") or ""),
        _as_str(p.get("pbk") or ""), _as_str(p.get("sid") or ""), _as_str(p.get("spx") or ""),
        _as_str(p.get("fp") or ""), _as_str(p.get("alpn") or "").lower(),
        _as_str(p.get("allowInsecure") or ""), _as_str(p.get("extra") or ""),
        _as_str(p.get("plugin") or ""), _as_str(p.get("obfs") or ""),
        _as_str(p.get("obfsPassword") or ""), _as_str(p.get("pcs") or ""),
        _as_str(p.get("vcn") or ""),
    )

def parse_and_dedupe(raw_uris: list[str]) -> tuple[list[tuple[str, dict]], Counter]:
    unique, seen, skipped, failures = [], set(), Counter(), []
    for uri in raw_uris:
        scheme = uri.split("://", 1)[0].lower()
        p = parse_config(uri)
        if p is None:
            reason = LAST_PARSE_ERROR or "PARSE_FAILED"
            skipped[f"{scheme} (parse failed)"] += 1
            if len(failures) < 200:
                failures.append(f"{scheme} id={_uri_id(uri)} PARSE_FAILED {reason}")
            continue
        fp = fingerprint(p, uri)
        if fp in seen:
            skipped["duplicate (same connection)"] += 1
            continue
        seen.add(fp)
        if p.get("_opaque"):
            skipped[f"{scheme} (retained, not testable)"] += 1
        unique.append((uri, p))
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    _write(LOG_DIR / "parse_failed.txt", failures)
    return unique, skipped

# ---------------- Iran reachability gate (check-host.net) ----------------
class CheckHostError(Exception):
    pass

@dataclass
class IranResult:
    verdict: str               # PASS | FAIL | ERROR
    detail: str = ""
    reports: str = ""

def _ch_session() -> requests.Session:
    s = getattr(_CH_TLS, "session", None)
    if s is None:
        s = requests.Session()
        s.trust_env = False
        s.headers.update({"Accept": "application/json", "User-Agent": "proxy-pipeline/iran-check"})
        if FETCH_PROXIES:
            s.proxies.update(FETCH_PROXIES)
        _CH_TLS.session = s
    return s

def _ch_sleep(seconds: float) -> None:
    if seconds > 0 and STOP.wait(seconds):
        raise TaskSkipped()
    _check_stop()

def _ch_throttle() -> None:
    global _CH_LAST
    with _CH_RATE_LOCK:
        wait = _CH_LAST + CH_MIN_INTERVAL - time.monotonic()
        if wait > 0:
            _ch_sleep(wait)
        _CH_LAST = time.monotonic()

def _ch_get(path: str, params=None):
    last = ""
    for attempt in range(CH_API_ATTEMPTS):
        _ch_throttle()
        try:
            r = _ch_session().get(CHECKHOST_API + path, params=params, timeout=CH_HTTP_TIMEOUT)
        except requests.RequestException as e:
            raise CheckHostError(f"{type(e).__name__} on {path}") from e
        if r.status_code == 429:
            try:
                backoff = max(float(r.headers.get("Retry-After", 5)), 5)
            except ValueError:
                backoff = 5.0
            last = "HTTP 429"
            _ch_sleep(backoff)
            continue
        if r.status_code >= 500:
            last = f"HTTP {r.status_code}"
            _ch_sleep(2 * (attempt + 1))
            continue
        if r.status_code >= 400:
            raise CheckHostError(f"HTTP {r.status_code} on {path}")
        try:
            data = r.json()
        except ValueError as e:
            raise CheckHostError(f"invalid JSON from {path}") from e
        if isinstance(data, dict) and data.get("ok") == 0:
            raise CheckHostError(f"API error on {path}: {data.get('error', 'unknown')}")
        return data
    raise CheckHostError(f"giving up on {path} after {CH_API_ATTEMPTS} attempts ({last})")

def checkhost_iran_nodes() -> list[str]:
    nodes = _ch_get("/nodes/hosts").get("nodes", {})
    if isinstance(nodes, dict):
        return sorted(n for n, i in nodes.items()
                      if "iran" in json.dumps(i.get("location", [])).lower())
    return sorted(n for n in nodes if re.match(r"^ir\d+\.", n))

def _ch_wait_result(request_id: str, expected: list[str]) -> dict:
    deadline = time.monotonic() + CH_RESULT_TIMEOUT
    while True:
        data = _ch_get(f"/check-result/{request_id}")
        results = data.get("nodes", data) if isinstance(data, dict) else {}
        if all(results.get(n) is not None for n in expected) or time.monotonic() >= deadline:
            return {n: results.get(n) for n in expected}
        _ch_sleep(CH_POLL_SECONDS)

def _ch_ping_stats(node_result) -> dict:
    ok = total = 0
    def walk(x):
        nonlocal ok, total
        if isinstance(x, list):
            if x and isinstance(x[0], str):
                total += 1
                ok += x[0] == "OK"
            else:
                for i in x: walk(i)
    walk(node_result)
    return {"ok": ok, "total": total}

def _ch_tcp_stats(node_result) -> dict:
    entry = None
    def walk(v):
        nonlocal entry
        if entry is None:
            if isinstance(v, dict): entry = v
            elif isinstance(v, list):
                for i in v: walk(i)
    walk(node_result)
    return {"connected": entry is not None and "time" in entry}

def _ch_aggregate(flags, rule) -> str:
    flags = list(flags)
    if not flags: return "FAIL"
    if rule == "any": return "PASS" if any(flags) else "FAIL"
    if rule == "all": return "PASS" if all(flags) else "FAIL"
    return "PASS" if sum(flags) * 2 > len(flags) else "FAIL"

def _ch_combine(pv, tv) -> str:
    if "ERROR" in (pv, tv): return "ERROR"
    if tv is None: return pv
    if pv is None: return tv
    if pv == "PASS" and tv in ("PASS", "SKIP"): return "PASS"
    return "FAIL"

def _ch_run_check(kind: str, target: str) -> dict:
    acquired = False
    while not acquired:
        _check_stop()
        acquired = _CH_INFLIGHT.acquire(timeout=0.5)
    try:
        start = _ch_get(f"/check-{kind}",
                        params=[("host", target)] + [("node", n) for n in IRAN_NODES])
        if not isinstance(start, dict) or "request_id" not in start:
            raise CheckHostError(f"check-{kind} returned no request_id")
        nodes = list(start.get("nodes", {}).keys()) or IRAN_NODES
        results = _ch_wait_result(start["request_id"], nodes)
        if kind == "ping":
            per = {n: _ch_ping_stats(results.get(n)) for n in nodes}
            verdict = _ch_aggregate([s["ok"] > IRAN_MIN_OK for s in per.values()
                                     if s["total"] > 0], IRAN_RULE)
        else:
            per = {n: _ch_tcp_stats(results.get(n)) for n in nodes}
            verdict = _ch_aggregate([s["connected"] for s in per.values()], IRAN_RULE)
        return {"verdict": verdict, "per_node": per, "report": start.get("permanent_link")}
    finally:
        _CH_INFLIGHT.release()

class _CHEntry:
    __slots__ = ("event", "result", "error")
    def __init__(self):
        self.event = threading.Event()
        self.result = None
        self.error = None

def _ch_cached(key: tuple, kind: str, target: str) -> dict:
    with _CH_CACHE_LOCK:
        entry = _CH_CACHE.get(key)
        owner = entry is None
        if owner:
            entry = _CH_CACHE[key] = _CHEntry()
        else:
            _CH_STATS["cache_hits"] += 1
    if not owner:
        while not entry.event.wait(0.5):
            _check_stop()
        if isinstance(entry.error, TaskSkipped):
            raise TaskSkipped()
        if entry.error is not None:
            raise CheckHostError(str(entry.error))
        return entry.result
    try:
        entry.result = _ch_run_check(kind, target)
        _CH_STATS["checks"] += 1
    except TaskSkipped:
        entry.error = TaskSkipped()
        with _CH_CACHE_LOCK:
            _CH_CACHE.pop(key, None)
        raise
    except CheckHostError as e:
        entry.error = e
        _CH_STATS["errors"] += 1
    except Exception as e:
        entry.error = CheckHostError(f"{type(e).__name__}: {e}")
        _CH_STATS["errors"] += 1
    finally:
        entry.event.set()
    if entry.error is not None:
        raise entry.error
    return entry.result

def iran_reachability(p: dict) -> IranResult:
    if IRAN_MODE == "off":  # fix: off must pass, not ERROR (combine(None, None) was None)
        return IranResult("PASS", detail="gate off")
    host = _as_str(p.get("address")).lower().rstrip(".")
    port = int(p.get("port") or 0)
    tcp_target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    pv = tv = None
    details, reports = [], []
    try:
        if IRAN_MODE in ("ping", "ping+tcp"):
            pr = _ch_cached(("ping", host), "ping", host)
            pv = pr["verdict"]
            details.append("ping " + " ".join(
                f"{n.split('.')[0]}:{s['ok']}/{s['total']}" for n, s in pr["per_node"].items()))
            if pr.get("report"): reports.append(pr["report"])
        if IRAN_MODE in ("tcp", "ping+tcp"):
            tr = _ch_cached(("tcp", host, port), "tcp", tcp_target)
            tv = tr["verdict"]
            details.append("tcp " + " ".join(
                f"{n.split('.')[0]}:{'OK' if s['connected'] else 'X'}" for n, s in tr["per_node"].items()))
            if tr.get("report"): reports.append(tr["report"])
    except CheckHostError as e:
        return IranResult("ERROR", f"check-host: {e}", " | ".join(reports))
    return IranResult(_ch_combine(pv, tv), " | ".join(details), " | ".join(reports))

# ---------------- Worker / pipeline ----------------
@dataclass
class Outcome:
    alive: bool
    reason: str = "PASS"
    detail: str = ""
    iran: "IranResult | None" = None

@dataclass
class Verdict:
    uri_id: str
    protocol: str
    address: str
    alive: bool
    reason: str
    detail: str = ""
    iran: str = ""
    iran_detail: str = ""
    iran_reports: str = ""

def test_worker(p: dict) -> Outcome:
    _check_stop()
    iran = iran_reachability(p)
    _check_stop()
    if iran.verdict == "PASS":
        return Outcome(True, reason="PASS", iran=iran)
    if iran.verdict == "FAIL":
        return Outcome(False, reason="IRAN_UNREACHABLE", detail=iran.detail, iran=iran)
    return Outcome(False, reason="IRAN_CHECK_ERROR", detail=iran.detail, iran=iran)

def _render_bar(prefix: str, done: int, total: int, start: float, extra: str) -> None:
    pct = done / total if total else 1.0
    filled = int(30 * pct)
    bar = "\u2588" * filled + "\u2591" * (30 - filled)
    elapsed = time.time() - start
    eta = (elapsed / done) * (total - done) if done else 0.0
    if not IS_TTY:
        if done % 50 == 0 or done == total:
            print(f"  {prefix} {done}/{total}  {extra}", flush=True)
        return
    sys.stdout.write(f"\r  {prefix} [{bar}] {done}/{total} ({pct * 100:5.1f}%)  {extra}  ETA {eta:4.0f}s\x1b[K")
    sys.stdout.flush()

def _endline() -> None:
    if IS_TTY:
        sys.stdout.write("\n")
        sys.stdout.flush()

def _write(path: Path, uris: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(uris) + ("\n" if uris else ""))
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)

class LineWriter:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._f = path.open("w", encoding="utf-8", newline="\n")
    def write(self, line: str) -> None:
        self._f.write(line + "\n")
        self._f.flush()
    def __enter__(self) -> "LineWriter":
        return self
    def __exit__(self, *exc) -> bool:
        try:
            self._f.flush()
            os.fsync(self._f.fileno())
        finally:
            self._f.close()
        return False

def _write_verdicts(path: Path, verdicts: list[Verdict]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for i, v in enumerate(verdicts, 1):
            f.write(f"[{i}] Config ID: {v.uri_id}\n")
            f.write(f"Protocol: {v.protocol} | Address: {v.address}\n")
            f.write(f"Verdict: {'ALIVE' if v.alive else 'DEAD'} | Reason: {v.reason}\n")
            if v.iran:
                f.write(f"Iran check: {v.iran}" + (f" | {v.iran_detail}" if v.iran_detail else "") + "\n")
            if v.iran_reports:
                f.write(f"Iran report: {v.iran_reports}\n")
            if v.detail:
                f.write(f"Detail: {v.detail}\n")
            f.write("-" * 80 + "\n")

def write_summary_files(duration_s: float) -> None:
    SUMMARY["duration_s"] = round(duration_s, 1)
    SUMMARY["timestamp_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        (LOG_DIR / "summary.json").write_text(json.dumps(SUMMARY, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    gh = os.environ.get("GITHUB_STEP_SUMMARY")
    if not gh:
        return
    lines = ["## Proxy pipeline (Iran-only gate)", "", f"- Steps: `{SUMMARY.get('steps')}`",
             f"- Duration: {SUMMARY['duration_s']}s", ""]
    src = SUMMARY.get("source")
    if src:
        lines += [f"**Source:** {src['unique']} unique / {src['raw']} raw configs ({src['failed_urls']} URLs failed)", ""]
    ir = SUMMARY.get("iran")
    if ir:
        lines += ["### Iran reachability (check-host.net)", "",
                  f"- Mode: `{ir['mode']}` | Rule: `{ir['rule']}` | Iran nodes: {len(ir['nodes'])}",
                  f"- Unique targets: {ir['targets']} | Cache hits: {ir['cache_hits']} | API errors: {ir['api_errors']}",
                  f"- Configs gated: PASS {ir['pass']} | FAIL {ir['fail']} | ERROR {ir['error']}", ""]
        if ir.get("untestable"):
            lines += [f"- Untestable (no address:port): {sum(ir['untestable'].values())}", ""]
    try:
        with open(gh, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except OSError:
        pass

def prompt_steps() -> set[int] | None:
    print("\nSelect steps (combine with '+'):")
    print("1 = Source")
    print("2 = Iran check-host")
    print("\nExamples: 1  |  1+2")
    while True:
        try:
            ans = input("Steps to run: ").strip()
        except EOFError:
            print()
            return None
        if not ans:
            continue
        try:
            steps = _parse_steps(ans)
        except ValueError as e:
            print(f"  {e}")
            continue
        if STEP_ENDPOINT in steps and STEP_SOURCE not in steps:
            print("  A source step (1) is required when running tests.")
            continue
        return steps

def _parse_steps(s: str) -> set[int]:
    steps = set()
    for t in re.split(r"[+,\s]+", s.strip()):
        if not t:
            continue
        if t in ("1", "2"):
            steps.add(int(t))
        else:
            raise ValueError(f"Unknown step '{t}' — valid: 1,2")
    if not steps:
        raise ValueError("No steps given.")
    return steps

def prompt_source() -> tuple[str, Path | None] | None:
    print("\nSource:")
    print("[1] Fetch subscription URLs (sub_links.txt)  (default)")
    print("[2] Custom config file (.txt)")
    while True:
        try:
            ans = input("Choice [1-2, default 1]: ").strip()
        except EOFError:
            print()
            return ("fetch", None)
        if ans in ("", "1"):
            return ("fetch", None)
        if ans == "2":
            path = prompt_custom_file()
            return None if path is None else ("custom", path)
        print("  Invalid. Enter 1 or 2.")

def prompt_custom_file() -> Path | None:
    print(f"\nCustom config file (.txt). Looked up in:\n{SCRIPT_DIR}")
    while True:
        try:
            name = input("Filename: ").strip()
        except EOFError:
            print()
            return None
        if not name:
            return None
        if not name.lower().endswith(".txt"):
            name += ".txt"
        for candidate in (SCRIPT_DIR / name, Path(name)):
            if candidate.exists():
                return candidate
        print(f"  Not found: {name}")

def run_source_fetch() -> list[tuple[str, dict]] | None:
    log("[Step 1] Fetch")
    try:
        urls, inline = load_urls()
    except FileNotFoundError as e:
        log(f"[Step 1] ERROR: {e}")
        return None
    if not urls and not inline:
        log(f"[Step 1] ERROR: {LINKS_FILE} contains no URLs.")
        return None
    results = {}
    if urls:
        with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as ex:
            futs = {ex.submit(fetch_once, u): u for u in urls}
            for f in as_completed(futs):
                results[futs[f]] = f.result()
    raw_uris, failures = [], []
    for url in urls:
        ok, content = results.get(url, (False, "not fetched"))
        if not ok:
            failures.append((url, content))
            log(f"[Step 1]   FAILED source={_uri_id(url)}: {content}")
            continue
        extracted = extract_configs(normalize_to_text(content))
        log(f"[Step 1]   {len(extracted):5d} configs  source={_uri_id(url)}")
        raw_uris.extend(extracted)
    if inline:
        log(f"[Step 1]   {len(inline):5d} configs  (inline links from {LINKS_FILE.name})")
        raw_uris.extend(u for line in inline for u in clean_inline(line))
    unique, skipped = parse_and_dedupe(raw_uris)
    log(f"[Step 1] Total: {len(raw_uris)}  Unique: {len(unique)}")
    if skipped:
        log("[Step 1]   Skipped: " + ", ".join(f"{k}={v}" for k, v in skipped.most_common()))
    if unique:
        _write(ALIVE_DIR / "all.txt", [u for u, _ in unique])
        log(f"[Step 1] Saved: {ALIVE_DIR / 'all.txt'}")
    else:
        log("[Step 1] No usable source configs; existing all.txt preserved.")
    if failures:
        fail_log = LOG_DIR / "failed.txt"
        with fail_log.open("w", encoding="utf-8", newline="\n") as f:
            for i, (url, err) in enumerate(failures, 1):
                f.write(f"[{i}] source={_uri_id(url)}\nERROR: {err}\n{'-' * 80}\n")
        log(f"[Step 1] Saved failure log: {fail_log}")
    SUMMARY["source"] = {"urls": len(urls), "failed_urls": len(failures), "raw": len(raw_uris),
                         "unique": len(unique), "skipped": dict(skipped)}
    return unique

def run_source_custom(path: Path) -> list[tuple[str, dict]] | None:
    log(f"[Step 1] Custom config file: {path}")
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except OSError as e:
        log(f"[Step 1] ERROR: cannot read {path}: {e}")
        return None
    raw_uris = extract_configs(normalize_to_text(raw))
    configs, skipped = parse_and_dedupe(raw_uris)
    log(f"[Step 1] Loaded {len(configs)} unique configs")
    if skipped:
        log("[Step 1]   Skipped: " + ", ".join(f"{k}={v}" for k, v in skipped.most_common()))
    if configs:
        _write(ALIVE_DIR / "all.txt", [u for u, _ in configs])
        log(f"[Step 1] Saved: {ALIVE_DIR / 'all.txt'}")
    else:
        log("[Step 1] No usable source configs; existing all.txt preserved.")
    SUMMARY["source"] = {"custom_file": str(path), "raw": len(raw_uris), "unique": len(configs),
                         "failed_urls": 0, "skipped": dict(skipped)}
    return configs

def run_iran_check(configs: list[tuple[str, dict]], args: argparse.Namespace) -> list[tuple[str, dict]]:
    label = "Step 2 (Iran)"
    log(f"[{label}] Iran reachability gate: mode={IRAN_MODE} rule={IRAN_RULE}")
    # fix: opaque / address-less configs (ssr, wg, tuic, unparseable hy2...) have no
    # address:port to probe; retain them in all.txt but never gate them against ":0".
    untestable = Counter()
    if IRAN_MODE == "off":
        testable = list(configs)
    else:
        testable = []
        for u, p in configs:
            if (p.get("_opaque") or not _valid_host(p.get("address"))
                    or not 1 <= _safe_int(p.get("port")) <= 65535):
                untestable[p.get("protocol", "?")] += 1
                continue
            testable.append((u, p))
    if untestable:
        log(f"[{label}]   {sum(untestable.values())} configs without a testable address:port "
            "(retained in all.txt, not gated): "
            + ", ".join(f"{k}={v}" for k, v in untestable.most_common()))
    if not testable:
        log(f"[{label}] Nothing testable.")
    if args.batch_count > 1:
        testable = [pair for pair in testable
                    if int(_uri_id(pair[0]), 16) % args.batch_count == args.batch_index]
    if args.limit:
        testable = testable[:args.limit]
    partial_mode = args.batch_count > 1 or bool(args.limit)
    SUMMARY["selection"] = {"batch_index": args.batch_index, "batch_count": args.batch_count,
                            "limit": args.limit, "selected": len(testable)}
    log(f"[{label}] Testing {len(testable)} configs (workers={args.workers})...")
    passed_pairs, verdicts = [], []
    passed = failed = iran_fail = iran_error = skipped_budget = 0
    start = time.time()
    with ExitStack() as stack:
        ww = stack.enter_context(LineWriter(ALIVE_DIR / "working.partial.txt"))
        live_log = stack.enter_context(LineWriter(LOG_DIR / "endpoint_live.jsonl"))
        ex = stack.enter_context(ThreadPoolExecutor(max_workers=args.workers))
        futures = {}
        queue = iter(testable)
        def fill():
            while len(futures) < args.workers and not STOP.is_set() and not deadline_exceeded():
                item = next(queue, None)
                if item is None:
                    break
                uri, p = item
                futures[ex.submit(test_worker, p)] = item
        def completed():
            fill()
            while futures:
                finished, _ = wait(tuple(futures), return_when=FIRST_COMPLETED)
                for fut in finished:
                    yield fut, futures.pop(fut)
                fill()
        done = 0
        try:
            for fut, (uri, p) in completed():
                done += 1
                try:
                    outcome = fut.result()
                except TaskSkipped:
                    if skipped_budget == 0:
                        _endline()
                        log(f"[{label}] Stop/time-budget reached — skipping remaining configs.")
                    skipped_budget += 1
                    continue
                except Exception as e:
                    failed += 1
                    _endline()
                    log(f"[{label}]   ERR id={_uri_id(uri)}: {type(e).__name__}")
                    verdicts.append(Verdict(_uri_id(uri), p.get("protocol", "?"),
                                            f"{p.get('address', '')}:{p.get('port', '')}",
                                            False, "WORKER_ERROR", type(e).__name__))
                    live_log.write(json.dumps({"id": _uri_id(uri), "reason": "WORKER_ERROR",
                                               "alive": False, "detail": type(e).__name__}))
                    continue
                if outcome.alive:
                    passed += 1
                    passed_pairs.append((uri, p))
                    ww.write(uri)
                elif outcome.reason == "IRAN_UNREACHABLE":
                    iran_fail += 1
                elif outcome.reason == "IRAN_CHECK_ERROR":
                    iran_error += 1
                else:
                    failed += 1
                verdicts.append(Verdict(
                    uri_id=_uri_id(uri), protocol=p.get("protocol", "?"),
                    address=f"{p.get('address', '')}:{p.get('port', '')}",
                    alive=outcome.alive, reason=outcome.reason, detail=outcome.detail,
                    iran=outcome.iran.verdict if outcome.iran else "",
                    iran_detail=outcome.iran.detail if outcome.iran else "",
                    iran_reports=outcome.iran.reports if outcome.iran else ""))
                v = verdicts[-1]
                live_log.write(json.dumps({"id": v.uri_id, "reason": v.reason, "alive": v.alive,
                                           "detail": v.detail, "iran": v.iran}, ensure_ascii=False))
                _render_bar(label, done, len(testable), start,
                            f"PASS {passed}  FAIL {iran_fail}  ERR {iran_error}"
                            + (f"  SKIP {skipped_budget}" if skipped_budget else ""))
        except KeyboardInterrupt:
            STOP.set()
            _endline()
            log(f"[{label}] Interrupted — cancelling queued tasks.")
            ex.shutdown(wait=False, cancel_futures=True)
    skipped_budget += max(0, len(testable) - done)  # includes configs never submitted
    complete = not partial_mode and not skipped_budget and not failed and not STOP.is_set()
    SUMMARY["scan_complete"] = complete
    SUMMARY["publishable"] = complete and passed > 0
    partial = ALIVE_DIR / "working.partial.txt"
    if complete and partial.stat().st_size:
        os.replace(partial, ALIVE_DIR / "working.txt")
    elif complete:
        log(f"Zero results: {partial}; previous working.txt preserved (inspect logs).")
    else:
        log(f"Partial scan: {partial}; previous working.txt preserved.")
    _endline()
    elapsed = time.time() - start
    verdict_path = LOG_DIR / "endpoint_checks.txt"
    _write_verdicts(verdict_path, verdicts)
    log(f"[{label}] PASS {passed}  FAIL(iran) {iran_fail}  ERROR {iran_error}  SKIPPED {skipped_budget}  ({elapsed:.0f}s)")
    log(f"[{label}] Results: {ALIVE_DIR / ('working.txt' if complete and passed else 'working.partial.txt')}")
    log(f"[{label}] Evidence: {verdict_path}")
    SUMMARY["iran"] = {"mode": IRAN_MODE, "rule": IRAN_RULE, "min_ok": IRAN_MIN_OK,
                       "nodes": IRAN_NODES,
                       "targets": _CH_STATS["checks"] + _CH_STATS["errors"],
                       "cache_hits": _CH_STATS["cache_hits"], "api_errors": _CH_STATS["errors"],
                       "pass": passed, "fail": iran_fail, "error": iran_error,
                       "untestable": dict(untestable)}
    return passed_pairs

def resolve_steps(args: argparse.Namespace) -> set[int] | None:
    raw = args.steps or os.environ.get("PROXY_STEPS")
    if raw:
        try:
            steps = _parse_steps(raw)
        except ValueError as e:
            log(f"ERROR: {e}")
            return None
    elif IS_TTY and not IN_CI:
        steps = prompt_steps()
        if steps is None:
            log("No steps given — exiting.")
            return None
    elif IN_CI:
        steps = {STEP_SOURCE, STEP_ENDPOINT}
        log("CI detected, no --steps given — defaulting to 1+2.")
    else:
        log("Non-interactive and no --steps given.")
        log(f"Example:  python {Path(__file__).name} --steps '1+2'")
        return None
    if STEP_ENDPOINT in steps and STEP_SOURCE not in steps:
        log("ERROR: a source step (1) is required when running tests.")
        return None
    return steps

def _resolve_custom_path(arg: str) -> Path:
    p = Path(arg)
    if not p.exists():
        p = SCRIPT_DIR / arg
    return p

def run_pipeline(args: argparse.Namespace, steps: set[int]) -> int:
    global FETCH_PROXIES, DEADLINE, ALIVE_DIR, LOG_DIR, STRICT_PARAMS
    global IRAN_MODE, IRAN_RULE, IRAN_MIN_OK, IRAN_NODES, _CH_LAST
    base = Path(args.out_dir).expanduser() if args.out_dir else Path(".")
    ALIVE_DIR = base / "ALIVE"
    LOG_DIR = base / "logs"
    ensure_dirs()
    pipeline_start = time.time()
    SUMMARY.clear()
    SUMMARY["steps"] = sorted(steps)
    STOP.clear()
    DEADLINE = None
    FETCH_PROXIES = None
    STRICT_PARAMS = args.strict_params
    IRAN_MODE = args.iran_check
    IRAN_RULE = args.iran_rule
    IRAN_MIN_OK = args.iran_min_ok
    IRAN_NODES = []
    _CH_CACHE.clear()
    _CH_STATS.clear()
    _CH_LAST = 0.0
    run_logs = ["parse_failed.txt", "failed.txt", "summary.json", "fatal.txt",
                "endpoint_checks.txt", "endpoint_live.jsonl"]
    custom = _resolve_custom_path(args.custom_file).resolve() if args.custom_file else None
    interactive_choice = None
    if not args.custom_file and IS_TTY and not IN_CI and not args.steps and not os.environ.get("PROXY_STEPS"):
        interactive_choice = prompt_source()
        if interactive_choice is None:
            return 1
        if interactive_choice[0] == "custom" and interactive_choice[1]:
            custom = interactive_choice[1].resolve()
    for output in (LOG_DIR / name for name in run_logs):  # clear the last run's logs
        try:
            if custom is not None and custom == output.resolve():
                continue
        except OSError:
            pass
        output.unlink(missing_ok=True)
    fetch_proxy = args.fetch_proxy or os.environ.get("FETCH_PROXY") or ""
    if fetch_proxy:
        if fetch_proxy.lower().startswith("socks"):
            log("ERROR: socks fetch proxies require PySocks; not supported in this simplified build.")
            return 1
        FETCH_PROXIES = {"http": fetch_proxy, "https": fetch_proxy}
        log("Fetch proxy configured (address redacted)")
    if args.time_budget and args.time_budget > 0:
        DEADLINE = time.monotonic() + args.time_budget * 60
        log(f"Time budget: {args.time_budget:g} minutes")
    if args.custom_file:
        path = _resolve_custom_path(args.custom_file)
        if not path.exists():
            log(f"ERROR: custom file not found: {args.custom_file}")
            return 1
        loaded = run_source_custom(path)
    elif interactive_choice is not None:
        kind, path = interactive_choice
        loaded = run_source_fetch() if kind == "fetch" else run_source_custom(path)
    else:
        loaded = run_source_fetch()
    if loaded is None:
        return 1
    if not loaded:
        write_summary_files(time.time() - pipeline_start)
        log("No configs available — aborting.")
        return 1
    current = loaded
    if STEP_ENDPOINT in steps:
        if IRAN_MODE != "off":
            try:
                IRAN_NODES = checkhost_iran_nodes()
            except (CheckHostError, TaskSkipped) as e:
                log(f"ERROR: check-host.net node discovery failed: {e}")
                IRAN_NODES = []
            if not IRAN_NODES:
                log("ERROR: no Iran nodes available; existing outputs preserved. "
                    "Use --iran-check off to skip the gate.")
                write_summary_files(time.time() - pipeline_start)
                return 1
            log(f"Iran nodes ({len(IRAN_NODES)}): {', '.join(IRAN_NODES)}")
        else:
            log("Iran gate is OFF — all configs pass without reachability verification.")
        current = run_iran_check(current, args)
    write_summary_files(time.time() - pipeline_start)
    log(f"Pipeline complete. Final configs: {len(current)}")
    return 130 if STOP.is_set() else (2 if STEP_ENDPOINT in steps and not SUMMARY.get("publishable") else 0)

def _self_test_inputs(check) -> None:
    for line in ("Server1: trojan://pw@h.com:443", "trojan://pw@h.com:443 fast node"):
        check(f"inline cleanup {line}", clean_inline(line) == ["trojan://pw@h.com:443"])
    q = parse_config(clean_inline("vless://u@h.com:443?type=ws&amp;security=tls")[0])
    check("inline &amp; keeps TLS", bool(q) and q.get("tls") == "tls")
    saved = LINKS_FILE
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "links.txt"
        path.write_text("\ufeff# comment\nhttps://example.com/sub\n", encoding="utf-8")
        try:
            globals()["LINKS_FILE"] = path
            check("BOM ignored", load_urls() == (["https://example.com/sub"], []))
        finally:
            globals()["LINKS_FILE"] = saved

def _self_test_publishing(check) -> None:
    saved = {k: globals()[k] for k in ("ALIVE_DIR", "LOG_DIR", "DEADLINE", "test_worker")}
    saved_summary = dict(SUMMARY)
    configs = [(u, parse_config(u)) for u in (f"trojan://pw@h{i}.com:443" for i in range(3))]
    args = argparse.Namespace(batch_count=1, batch_index=0, limit=0, workers=1)
    def keeps_old(worker, budget: float | None = None) -> bool:
        working = ALIVE_DIR / "working.txt"
        working.write_text("old\n", encoding="utf-8")
        globals().update(test_worker=worker,
                         DEADLINE=None if budget is None else time.monotonic() + budget)
        with redirect_stdout(io.StringIO()):
            run_iran_check(configs, args)
        return working.read_text(encoding="utf-8") == "old\n"
    def slow(_p):
        time.sleep(0.3)
        return Outcome(True)
    def crash(p):
        if p["address"] != "h0.com":
            raise RuntimeError("boom")
        return Outcome(True)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            globals().update(ALIVE_DIR=Path(tmp) / "ALIVE", LOG_DIR=Path(tmp) / "logs")
            ensure_dirs()
            check("time budget stop is partial", keeps_old(slow, budget=0.15))
            check("worker error is partial", keeps_old(crash))
    finally:
        globals().update(saved)
        SUMMARY.clear()
        SUMMARY.update(saved_summary)

def run_self_test() -> int:
    failures = []
    def check(name, cond):
        if not cond:
            failures.append(name)
    vmess = base64.b64encode(json.dumps({"v": "2", "ps": "t", "add": "example.com", "port": "443",
                                       "id": "11111111-2222-3333-4444-555555555555", "aid": "0", "net": "ws",
                                       "host": "cdn.example.com", "path": "/ws", "tls": "tls"}).encode()).decode()
    p = parse_config(f"vmess://{vmess}#name")
    check("vmess json parsed", p is not None and p.get("address") == "example.com")
    check("vmess host", bool(p) and p.get("host") == "cdn.example.com")
    p = parse_config("vless://uuid-1@example.com:443?type=ws&security=tls&path=%2Fx")
    check("vless parsed", p is not None and p.get("port") == 443)
    check("vless path decoded", bool(p) and p.get("path") == "/x")
    p = parse_config("vless://uuid-1@example.com:443?publicKey=PBK&shortId=ab&security=reality")
    check("reality alias pbk", bool(p) and p.get("pbk") == "PBK")
    check("reality alias sid", bool(p) and p.get("sid") == "ab")
    p = parse_config("vless://uuid-1@example.com:443?type=ws&security=tls&foo=bar")
    check("unknown param tolerated", p is not None and "foo" in p.get("_dropped", set()))
    p = parse_config("trojan://pass@example.com:443?allowInsecure=1")
    check("allowInsecure parsed", bool(p) and p.get("allowInsecure") is True)
    p = parse_config("ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388#x")
    check("ss base64 userinfo", p is not None and p.get("method") == "aes-256-gcm")
    check("bad vmess rejected", parse_config("vmess://not-base64!!") is None)
    bad = base64.b64encode(json.dumps({"v": "2", "ps": "t", "add": "example.com", "port": 443,
                                       "id": "11111111-2222-3333-4444-555555555555", "aid": 0, "net": "ws",
                                       "host": ["a", "b"], "path": 123, "tls": True, "sni": 42}).encode()).decode()
    p = parse_config(f"vmess://{bad}")
    check("vmess non-string fields survive parse", p is not None)
    check("vmess tls bool normalized", bool(p) and p.get("tls") == "tls")
    check("vmess host list joined", bool(p) and p.get("host") == "a,b")
    try:
        if p is not None:
            fingerprint(p)
        check("vmess non-string fields survive fingerprint", True)
    except Exception:
        check("vmess non-string fields survive fingerprint", False)
    uris = extract_configs("see vmess://abc.def.ghi?x=1, and ss://zzz. Also ss://yyy.")
    check("trailing punctuation stripped", all(not u.endswith(".") and not u.endswith(",") for u in uris))
    check("three links extracted", len(uris) == 3)
    keep = extract_configs("vless://u@h.com:443?type=ws&path=/a)")
    check("sanitize keeps legit trailing char", bool(keep) and keep[0].endswith("path=/a)"))
    a = parse_config("vless://same@example.com:443?type=ws&security=tls")
    b = parse_config("vless://same@example.com:443?security=tls&type=ws")
    check("fingerprint ignores label", bool(a) and bool(b) and fingerprint(a) == fingerprint(b))
    r1 = parse_config("vless://u@1.2.3.4:443?security=reality&sni=a.com&pbk=KEY_A&type=tcp")
    r2 = parse_config("vless://u@1.2.3.4:443?security=reality&sni=a.com&pbk=KEY_B&type=tcp")
    check("fingerprint distinguishes pbk", bool(r1) and bool(r2) and fingerprint(r1) != fingerprint(r2))
    i1 = parse_config("trojan://pw@h.com:443")
    i2 = parse_config("trojan://pw@h.com:443?allowInsecure=1")
    check("fingerprint distinguishes allowInsecure", bool(i1) and bool(i2) and fingerprint(i1) != fingerprint(i2))
    # ported: plain proxies are testable (address:port is all the Iran gate needs)
    for link in ("socks5://66.42.224.229:41679", "socks4://139.255.94.123:57853",
                 "socks4a://user@139.255.94.123:57853", "http://157.10.97.101:8181",
                 "https://84.17.47.149:9002"):
        q = parse_config(link)
        check(f"plain proxy {link}", bool(q) and extract_configs(link) == [link]
              and not q.get("_opaque") and 1 <= q.get("port", 0) <= 65535)
    check("http proxy with path rejected", parse_config("http://1.2.3.4:8080/sub") is None)
    q = parse_config("https://84.17.47.149:9002")
    check("https proxy tls flag", bool(q) and q.get("tls") == "tls")
    pin = "ab" * 32
    q = parse_config(f"trojan://pw@h.com:443?pcs={pin}&allowInsecure=1")
    check("pcs parsed", bool(q) and q.get("pcs") == pin)
    q = parse_config(f"hy2://pw@h.com:443?insecure=1&pinSHA256={':'.join(['AB'] * 32)}")
    check("pinSHA256 normalized", bool(q) and q.get("pcs") == pin)
    check("web links ignored", not extract_configs(
        "https://example.com/sub http://1.2.3.4:2096/sub/abc https://t.me/x"))
    check("sub: forces subscription", _classify_line("sub:https://sub.example.com:8443") == ("url", "https://sub.example.com:8443"))
    check("proxy: forces link", _classify_line("proxy:http://1.2.3.4:8080?foo=bar") == ("link", "http://1.2.3.4:8080?foo=bar"))
    check("path sub stays url", _classify_line("https://sub.example.com/api?token=x")[0] == "url")
    r = repair_uri("ss://11111111-2222-3333-4444-555555555555@h.com:443?encryption=none&type=ws#n")
    check("ss-labeled vless repaired", r.startswith("vless://") and parse_config(r) is not None)
    vj = base64.b64encode(json.dumps({"add": "h.com", "port": "443", "id": "u"}).encode()).decode()
    r = repair_uri(f"ss://{vj}#n")
    check("ss-labeled vmess repaired", r.startswith("vmess://") and parse_config(r) is not None)
    q = parse_config("ssr://abc")
    check("ssr retained opaque", bool(q) and q.get("_opaque") is True)
    ps = _ch_ping_stats([[["OK", 0.04, "1.2.3.4"], ["OK", 0.05, "1.2.3.4"],
                          ["OK", 0.04, "1.2.3.4"], ["OK", 0.06, "1.2.3.4"]]])
    check("ch ping stats", ps == {"ok": 4, "total": 4})
    ts = _ch_tcp_stats([{"time": 0.03, "address": "1.2.3.4"}])
    check("ch tcp stats", ts["connected"])
    check("ch tcp no data", not _ch_tcp_stats(None)["connected"])
    check("ch majority", _ch_aggregate([True, True, False], "majority") == "PASS")
    check("ch all", _ch_aggregate([True, False], "all") == "FAIL")
    check("ch combine", _ch_combine("PASS", "PASS") == "PASS" and _ch_combine("PASS", "FAIL") == "FAIL"
          and _ch_combine("ERROR", "PASS") == "ERROR" and _ch_combine(None, "PASS") == "PASS")
    _self_test_inputs(check)
    _self_test_publishing(check)
    print("self-test: " + ("OK" if not failures else "FAILED " + ", ".join(failures)))
    return 0 if not failures else 1

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Proxy config scanner: source -> Iran check-host reachability (no endpoint/egress/speed).")
    parser.add_argument("--steps", default=None,
                        help="Step combo, e.g. '1+2'. CI default: 1+2. Env: PROXY_STEPS.")
    parser.add_argument("--custom-file", default=None)
    parser.add_argument("--workers", type=int, default=40)
    parser.add_argument("--time-budget", type=float, default=0,
                        help="Minutes; stop gracefully after this (0 = unlimited).")
    parser.add_argument("--fetch-proxy", default=None,
                        help="HTTP proxy for fetching subscriptions. Env: FETCH_PROXY.")
    parser.add_argument("--iran-check", choices=("off", "ping", "tcp", "ping+tcp"),
                        default=os.environ.get("IRAN_CHECK", "tcp"),
                        help="check-host.net Iran gate mode. Env: IRAN_CHECK.")
    parser.add_argument("--iran-rule", choices=("any", "majority", "all"),
                        default=os.environ.get("IRAN_RULE", "majority"),
                        help="How Iran node verdicts combine (default: majority). Env: IRAN_RULE.")
    parser.add_argument("--iran-min-ok", type=int, default=3,
                        help="Ping node PASS needs strictly more OK pings than this (default 3 -> 4/4).")
    parser.add_argument("--strict-params", action="store_true")
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--limit", type=int, default=0,
                        help="Test at most N selected configs (0 = all); save partial results.")
    parser.add_argument("--batch-count", type=int, default=1,
                        help="Number of deterministic partitions of the same input snapshot.")
    parser.add_argument("--batch-index", type=int, default=0,
                        help="Zero-based partition to test.")
    parser.add_argument("--self-test", action="store_true")
    return parser

def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()
    if args.limit < 0 or args.batch_count < 1 or not 0 <= args.batch_index < args.batch_count:
        parser.error("--limit >= 0 and 0 <= --batch-index < --batch-count required")
    if args.workers < 1:
        parser.error("--workers must be positive")
    if args.iran_min_ok < 0:
        parser.error("--iran-min-ok must be nonnegative")
    if not math.isfinite(args.time_budget) or args.time_budget < 0:
        parser.error("--time-budget must be finite and nonnegative")
    if args.self_test:
        return run_self_test()
    steps = resolve_steps(args)
    if steps is None:
        return 1
    log(f"Selected steps: {sorted(steps)}")
    try:
        return run_pipeline(args, steps)
    except KeyboardInterrupt:
        STOP.set()
        log("Stopped by user.")
        return 130
    except Exception as e:
        import traceback
        ensure_dirs()
        fatal_log = LOG_DIR / "fatal.txt"
        fatal_log.write_text(traceback.format_exc(), encoding="utf-8")
        log(f"Fatal error: {type(e).__name__}: {e}")
        log(f"Traceback logged to: {fatal_log}")
        return 1

if __name__ == "__main__":
    sys.exit(main())
