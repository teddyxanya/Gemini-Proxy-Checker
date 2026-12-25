#!/usr/bin/env python3
"""
e0f.cx Private Multi-Profile Telegram-Managed Subscription Daemon
- Serves additional protocols (AWG 2.0 & 3.1, Mieru, TrustTunnel, Hysteria 2, NaiveProxy) to Shadowrocket.
- Multi-profile management via Telegram Bot (@podpisici_bot):
    - /newprofile <name>  -> creates separate AWG configs on e0f + gives subscription link
    - /delprofile <name>  -> deletes that profile's AWG configs on e0f to free slots
    - /profiles           -> lists all profiles and their subscription links
    - /status             -> status of all servers, slots, and profiles
    - /sync               -> force refresh from e0f API
- AmneziaWG configs are strictly isolated: each profile only uses its own configs.
- Slot limit monitoring: notifies in Telegram if any server runs out of slots.
- Shared protocols (TrustTunnel, Mieru, Hysteria 2, NaiveProxy) are automatically included across all profiles.
"""

import os
import sys
import re
import shutil
import json
import base64
import time
import logging
import threading
import secrets
import hmac
import urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
import shutil
import requests
from typing import Optional, List, Dict, Any

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("e0f-daemon")

BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"
PROFILES_FILE = BASE_DIR / "profiles.json"
STATE_FILE = BASE_DIR / "protocols_state.json"
CHECKER_STATE_FILE = BASE_DIR / "checker_state.json"
SHARED_PROTO_FILE = BASE_DIR / "shared_proto_state.json"

# In-memory and disk-backed cache for shared protocols to prevent 429 rate-limiting wiping nodes
shared_proto_cache: Dict[str, Any] = {
    "mieru": ([], []),
    "tt": ([], []),
    "hy2": ([], []),
    "naive": ([], [])
}


def load_shared_proto_cache_from_disk():
    global shared_proto_cache
    if SHARED_PROTO_FILE.exists():
        try:
            with open(SHARED_PROTO_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                for k in ["mieru", "tt", "hy2", "naive"]:
                    if k in data and isinstance(data[k], dict):
                        shared_proto_cache[k] = (data[k].get("nodes", []), data[k].get("servers", []))
            logger.info("Loaded shared protocols state from disk: " +
                        ", ".join([f"{k}: {len(v[0])} nodes" for k, v in shared_proto_cache.items()]))
        except Exception as e:
            logger.error(f"Error reading {SHARED_PROTO_FILE}: {e}")


def save_shared_proto_cache_to_disk():
    try:
        data = {
            k: {"nodes": v[0], "servers": v[1]}
            for k, v in shared_proto_cache.items()
        }
        with open(SHARED_PROTO_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    except Exception as e:
        logger.error(f"Error saving {SHARED_PROTO_FILE}: {e}")


def fetch_api_with_retry(endpoint: str, headers: dict, max_retries: int = 3, timeout: int = 15) -> Optional[requests.Response]:
    """Fetches an e0f API endpoint with polite retry and backoff on HTTP 429 (Too Many Requests)."""
    url = f"{API_BASE}/{endpoint.lstrip('/')}"
    for attempt in range(max_retries):
        try:
            r = requests.get(url, headers=headers, timeout=timeout)
            if r.status_code == 429:
                wait_s = 2.5 + attempt * 2
                logger.warning(f"Rate limited (429) on {endpoint}. Backing off for {wait_s:.1f}s (attempt {attempt+1}/{max_retries})...")
                time.sleep(wait_s)
                continue
            return r
        except Exception as ex:
            if attempt == max_retries - 1:
                logger.error(f"Network error on {endpoint}: {ex}")
                return None
            time.sleep(2)
    return None


def clean_base_url(url: str) -> str:
    """Strips quotes, backslashes, leading/trailing whitespace and slashes."""
    if not url:
        return ""
    return url.strip().strip('"\'').strip('\\/').rstrip('/\\')


def get_sub_urls(token: str) -> dict:
    """Returns primary (Origin VPS) and backup (Cloudflare Edge DR) subscription URLs."""
    origin_raw = os.getenv("ORIGIN_SUB_URL") or os.getenv("SUB_ORIGIN_URL")
    origin_base = clean_base_url(origin_raw)
    if not origin_base:
        vps_ip = os.getenv("VPS_IP", "127.0.0.1")
        port = os.getenv("PORT", "8088")
        origin_base = f"http://{vps_ip}:{port}"
    backup_raw = os.getenv("EDGE_SUB_URL") or os.getenv("BACKUP_SUB_URL") or os.getenv("PUBLIC_SUB_URL")
    backup_base = clean_base_url(backup_raw) or origin_base
    return {
        "origin": f"{origin_base}/sub?token={token}",
        "backup": f"{backup_base}/sub?token={token}",
        "mihomo": f"{origin_base}/mihomo?token={token}",
    }


def get_vps_base_url() -> str:
    """Returns base primary Origin URL using ORIGIN_SUB_URL or VPS_IP fallback"""
    origin_base = clean_base_url(os.getenv("ORIGIN_SUB_URL") or os.getenv("SUB_ORIGIN_URL"))
    if origin_base:
        return origin_base
    vps_ip = os.getenv("VPS_IP", "127.0.0.1")
    port = os.getenv("PORT", "8088")
    return f"http://{vps_ip}:{port}"
API_BASE = "https://e0f.cx/api"

# Cache: { sub_token: { "b64": str, "name": str, "awg_count": int, "total_count": int } }
profile_cache = {}
last_sync_time = 0
last_auth_alert_time = 0
sync_lock = threading.Lock()


def load_profile_cache_from_disk():
    """Populates profile_cache from local sub_cache_*.txt files so subscriptions never drop to 0 if e0f API is down."""
    global profile_cache
    profiles = load_profiles()
    for p_id, p_data in profiles.items():
        p_name = p_data["name"]
        p_sub = p_data["sub_token"]
        p_cache_file = BASE_DIR / f"sub_cache_{p_name}.txt"
        if p_cache_file.exists():
            try:
                b64 = p_cache_file.read_text(encoding="utf-8").strip()
                if b64:
                    padded = b64 + "=" * (-len(b64) % 4)
                    decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
                    lines = [l.strip() for l in decoded.splitlines() if l.strip()]
                    awg_count = sum(1 for l in lines if l.startswith("wg://"))
                    profile_cache[p_sub] = {
                        "b64": b64,
                        "name": p_name,
                        "awg_count": awg_count,
                        "total_count": len(lines)
                    }
                    logger.info(f"Loaded disk cache for profile '{p_name}': {len(lines)} nodes (AWG: {awg_count})")
            except Exception as e:
                logger.error(f"Error loading disk cache for '{p_name}': {e}")


AWG_KEY_MAP = {
    'headerprotectionkey': 'header_protection_key',
    'contentpaddingaddition': 'content_padding_addition',
    'randomtrailers': 'random_trailers'
}


def load_env() -> dict:
    env_vars = {}
    if ENV_FILE.exists():
        with open(ENV_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                env_vars[k] = v
                if k not in os.environ:
                    os.environ[k] = v
    return env_vars


def save_env_var(key: str, value: str):
    load_env()
    lines = []
    found = False
    if ENV_FILE.exists():
        with open(ENV_FILE, "r", encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if stripped.startswith(f"{key}=") or stripped.startswith(f"{key} ="):
                    lines.append(f'{key}="{value}"\n')
                    found = True
                else:
                    lines.append(line)
    if not found:
        lines.append(f'{key}="{value}"\n')
    with open(ENV_FILE, "w", encoding="utf-8") as f:
        f.writelines(lines)
    os.environ[key] = value


def auto_login_e0f() -> Optional[str]:
    """Authenticates with e0f.cx using EOF_EMAIL and EOF_PASSWORD to obtain a fresh JWT token."""
    env_vars = load_env()
    email = env_vars.get("EOF_EMAIL")
    password = env_vars.get("EOF_PASSWORD")
    if not email or not password:
        logger.warning("Auto-login skipped: EOF_EMAIL or EOF_PASSWORD not configured.")
        return None

    try:
        r = requests.post(
            f"{API_BASE}/auth/login-password",
            headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"},
            json={"email": email, "password": password},
            timeout=15
        )
        if r.status_code in (200, 201):
            data = r.json()
            new_token = data.get("accessToken")
            if new_token:
                save_env_var("EOF_TOKEN", new_token)
                logger.info("Successfully re-authenticated with e0f.cx API via password auto-login.")
                return new_token
        logger.error(f"Auto-login to e0f.cx failed: HTTP {r.status_code} - {r.text[:200]}")
    except Exception as e:
        logger.error(f"Exception during e0f.cx auto-login: {e}")
    return None


SMARTDNS_CACHE_TTL_SEC = 3600
_smartdns_cache_lock = threading.Lock()
_smartdns_cache: Dict[str, Any] = {"fetched_at": 0.0, "servers": []}


def fetch_e0f_smartdns_servers(force_refresh: bool = False) -> List[Dict[str, Any]]:
    """Fetch e0f.cx Smart DNS server list with 1-hour in-memory cache and auto-login retry."""
    now = time.time()
    with _smartdns_cache_lock:
        if (
            not force_refresh
            and _smartdns_cache["servers"]
            and (now - _smartdns_cache["fetched_at"]) < SMARTDNS_CACHE_TTL_SEC
        ):
            return list(_smartdns_cache["servers"])

    env_vars = load_env()
    token = env_vars.get("EOF_TOKEN") or os.environ.get("EOF_TOKEN") or ""
    if not token:
        token = auto_login_e0f() or ""
    if not token:
        logger.error("Smart DNS config fetch skipped: EOF_TOKEN unavailable.")
        return []

    url = f"{API_BASE}/smart-dns/config"
    for attempt in range(2):
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": "Mozilla/5.0",
        }
        try:
            r = requests.get(url, headers=headers, timeout=15)
            if r.status_code == 401 and attempt == 0:
                refreshed = auto_login_e0f()
                if refreshed:
                    token = refreshed
                    continue
            if r.status_code == 200:
                data = r.json()
                servers = data.get("servers") or []
                if isinstance(servers, list) and servers:
                    with _smartdns_cache_lock:
                        _smartdns_cache["fetched_at"] = time.time()
                        _smartdns_cache["servers"] = servers
                    logger.info(f"Cached {len(servers)} e0f.cx Smart DNS server entries.")
                    return list(servers)
                logger.warning("e0f.cx Smart DNS config returned empty servers list.")
                return []
            logger.error(f"e0f.cx Smart DNS config HTTP {r.status_code}")
            break
        except Exception as e:
            logger.error(f"Exception fetching e0f.cx Smart DNS config: {e}")
            break

    with _smartdns_cache_lock:
        return list(_smartdns_cache["servers"])


def resolve_smartdns_endpoint(region: str = "Russia", proto: str = "doh") -> Optional[str]:
    """Resolve personal e0f.cx Smart DNS server endpoint (default: Russia, doh)."""
    servers = fetch_e0f_smartdns_servers()
    if not servers:
        return None

    req_region = (region or "Russia").strip().lower()
    req_proto = (proto or "doh").strip().lower()
    if req_proto not in ("doh", "plain"):
        req_proto = "doh"

    selected = None
    for srv in servers:
        if not isinstance(srv, dict):
            continue
        srv_region = str(srv.get("region") or "").strip().lower()
        srv_name = str(srv.get("name") or "").strip().lower()
        if srv_region == req_region or req_region in srv_name:
            selected = srv
            break
    if selected is None:
        selected = servers[0]

    field = "doh" if req_proto == "doh" else "plainDns"
    endpoint = selected.get(field) or selected.get("doh") or selected.get("plainDns")
    if isinstance(endpoint, str) and endpoint.strip():
        return endpoint.strip()
    return None


def build_smartdns_host_file(server: str) -> Optional[str]:
    """Build personalized standalone [Host] file in memory from doheof.conf.template."""
    tpl_path = BASE_DIR / "doheof.conf.template"
    if not tpl_path.exists():
        logger.error("doheof.conf.template not found.")
        return None
    tpl = tpl_path.read_text(encoding="utf-8")
    return tpl.replace("<SMART_DNS_SERVER>", server)


def build_merged_smartdns_conf(server: str, update_url: str) -> Optional[str]:
    """Build full merged shadowrocket.conf in memory with personalized [Host] entries."""
    conf_path = BASE_DIR / "shadowrocket.conf"
    tpl_path = BASE_DIR / "doheof.conf.template"
    if not conf_path.exists() or not tpl_path.exists():
        logger.error("shadowrocket.conf or doheof.conf.template not found.")
        return None

    conf_text = conf_path.read_text(encoding="utf-8")
    tpl_text = tpl_path.read_text(encoding="utf-8")

    # Extract only the active `host = server:...` lines from the template
    host_lines = [
        line.replace("<SMART_DNS_SERVER>", server)
        for line in tpl_text.splitlines()
        if line.strip() and not line.strip().startswith("#") and line.strip() != "[Host]"
    ]

    # Strip `include = doheof.conf` (if present), update `update-url`, and ensure
    # `smartdns_direct.list` DOMAIN-SET rule is injected right before FINAL,PROXY
    smartdns_rule = "DOMAIN-SET,https://raw.githubusercontent.com/teddyxanya/Gemini-Proxy-Checker/main/smartdns_direct.list,DIRECT"
    has_smartdns_rule = any(smartdns_rule in line for line in conf_text.splitlines())

    cleaned_lines = []
    injected_rule = False
    for line in conf_text.splitlines():
        stripped = line.strip()
        if re.match(r"^include\s*=\s*doheof\.conf\s*$", stripped, flags=re.IGNORECASE):
            continue
        if re.match(r"^update-url\s*=", stripped, flags=re.IGNORECASE):
            cleaned_lines.append(f"update-url = {update_url}")
            continue
        if not has_smartdns_rule and not injected_rule and re.match(r"^FINAL\s*,", stripped, flags=re.IGNORECASE):
            cleaned_lines.append("# Injected Smart DNS DIRECT rule (all 7 e0f.cx categories)")
            cleaned_lines.append(smartdns_rule)
            injected_rule = True
        cleaned_lines.append(line)

    merged = "\n".join(cleaned_lines).rstrip()
    if "[Host]" in merged:
        merged += "\n\n# e0f.cx Smart DNS per-domain entries (injected dynamically)\n" + "\n".join(host_lines) + "\n"
    else:
        merged += "\n\n[Host]\n" + "\n".join(host_lines) + "\n"
    return merged


def build_self_update_url(headers: Any, path: str, query: str) -> str:
    """Build HTTPS self-referencing update-url from env or forwarded headers."""
    env_vars = load_env()
    base = (
        env_vars.get("ORIGIN_SUB_URL")
        or os.environ.get("ORIGIN_SUB_URL")
        or env_vars.get("EDGE_SUB_URL")
        or os.environ.get("EDGE_SUB_URL")
        or ""
    ).strip().rstrip("/")
    if not base:
        proto = headers.get("X-Forwarded-Proto", "https")
        host = headers.get("Host", "")
        if proto not in ("http", "https"):
            proto = "https"
        base = f"{proto}://{host}".rstrip("/")
    return f"{base}{path}?{query}" if query else f"{base}{path}"


VPN_STATUS_CACHE_TTL_SEC = 30
_vpn_status_lock = threading.Lock()
_vpn_status_cache: Dict[str, Any] = {"fetched_at": 0.0, "data": None}
_rotate_lock = threading.Lock()
_watchdog_state: Dict[str, Any] = {
    "last_check_at": 0.0,
    "last_ok": None,
    "last_reason": "",
    "failing": False,
    "last_alert_at": 0.0,
}


def _run_cmd_short(cmd: List[str], timeout: int = 8) -> tuple:
    import subprocess
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, (res.stdout or "").strip(), (res.stderr or "").strip()
    except Exception as exc:
        return -1, "", str(exc)


_pbk_cache: Dict[str, str] = {}


_auth_fail_lock = threading.Lock()
_auth_fail_tracker: Dict[str, List[float]] = {}
_auth_blocked_until: Dict[str, float] = {}


def _get_real_client_ip(headers: Any, client_address: tuple) -> str:
    xff = headers.get("X-Forwarded-For", "") if headers else ""
    if xff:
        return xff.split(",")[0].strip()
    xri = headers.get("X-Real-IP", "") if headers else ""
    if xri:
        return xri.strip()
    return str(client_address[0]) if client_address else "unknown"


def _is_ip_rate_limited(ip: str) -> bool:
    now = time.time()
    with _auth_fail_lock:
        until = _auth_blocked_until.get(ip, 0.0)
        if now < until:
            return True
        if until:
            _auth_blocked_until.pop(ip, None)
        return False


def _record_auth_result(ip: str, ok: bool) -> None:
    now = time.time()
    with _auth_fail_lock:
        if ok:
            _auth_fail_tracker.pop(ip, None)
            _auth_blocked_until.pop(ip, None)
            return
        hits = [t for t in _auth_fail_tracker.get(ip, []) if now - t < 300.0]
        hits.append(now)
        _auth_fail_tracker[ip] = hits
        if len(hits) >= 5:
            _auth_blocked_until[ip] = now + 600.0
            _auth_fail_tracker.pop(ip, None)
            logger.warning(f"Auth brute-force block activated for IP {ip} (600s)")


def check_dashboard_auth(headers: Any, query_token: str = "") -> bool:
    """Validate dashboard access via HTTP Basic Auth (or optional valid profiles.json token)."""
    env_vars = load_env()
    dash_user = (env_vars.get("DASHBOARD_USER") or os.environ.get("DASHBOARD_USER") or "").strip()
    dash_pass = env_vars.get("DASHBOARD_PASS") or os.environ.get("DASHBOARD_PASS") or ""

    auth_hdr = headers.get("Authorization", "") if headers else ""
    if dash_user and dash_pass and auth_hdr.startswith("Basic "):
        try:
            decoded = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8")
            if ":" in decoded:
                u, p = decoded.split(":", 1)
                if hmac.compare_digest(u, dash_user) and hmac.compare_digest(p, dash_pass):
                    return True
        except Exception:
            pass

    if query_token:
        profiles = load_profiles()
        valid_tokens = [
            p.get("sub_token") for p in profiles.values()
            if isinstance(p, dict) and p.get("sub_token")
        ]
        if any(hmac.compare_digest(query_token, vt) for vt in valid_tokens):
            return True

    return False


def _derive_reality_public_key(private_key: str) -> str:
    """Derive Reality public key via xray x25519 -i with in-memory cache."""
    if not private_key:
        return ""
    if private_key in _pbk_cache:
        return _pbk_cache[private_key]
    rc, out, _ = _run_cmd_short(["/usr/local/bin/xray", "x25519", "-i", private_key], timeout=8)
    if rc == 0 and out:
        for line in out.splitlines():
            low = line.lower()
            if "public key" in low or "publickey" in low or low.startswith("password"):
                parts = line.split(":", 1)
                if len(parts) == 2 and parts[1].strip():
                    pbk = parts[1].strip()
                    _pbk_cache[private_key] = pbk
                    return pbk
    return ""


def get_relay_protocol_links() -> List[Dict[str, Any]]:
    """Build ready-to-import Shadowrocket links from /usr/local/etc/xray/config.json (auth-gated only)."""
    cfg_path = Path("/usr/local/etc/xray/config.json")
    if not cfg_path.exists():
        return []
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning(f"Failed reading relay config for links: {exc}")
        return []

    env_vars = load_env()
    relay_host = (
        env_vars.get("RELAY_PUBLIC_HOST")
        or os.environ.get("RELAY_PUBLIC_HOST")
        or env_vars.get("VPS_IP")
        or ""
    ).strip()
    configured_pbk = (env_vars.get("RELAY_PUBLIC_KEY") or os.environ.get("RELAY_PUBLIC_KEY") or "").strip()
    origin_url = (env_vars.get("ORIGIN_SUB_URL") or os.environ.get("ORIGIN_SUB_URL") or "").strip()
    ws_host = urllib.parse.urlparse(origin_url).hostname or relay_host or "origin.your-domain.com"
    if not relay_host or relay_host == "127.0.0.1":
        relay_host = ws_host

    results: List[Dict[str, Any]] = []
    for ib in cfg.get("inbounds", []):
        if not isinstance(ib, dict):
            continue
        proto = str(ib.get("protocol") or "").lower()
        port = int(ib.get("port") or 0)
        listen = str(ib.get("listen") or "")
        settings = ib.get("settings") or {}
        stream = ib.get("streamSettings") or {}
        network = str(stream.get("network") or "tcp").lower()
        security = str(stream.get("security") or "none").lower()

        if proto == "vless":
            clients = settings.get("clients") or []
            if not clients:
                continue
            uid = str(clients[0].get("id") or "")
            flow = str(clients[0].get("flow") or "")
            if not uid:
                continue

            if port == 8443 and security == "reality":
                rs = stream.get("realitySettings") or {}
                sni = (rs.get("serverNames") or ["dl.google.com"])[0]
                sid = (rs.get("shortIds") or [""])[0]
                pbk = configured_pbk or _derive_reality_public_key(str(rs.get("privateKey") or ""))
                label = "VLESS + Reality (dl.google.com)"
                tag = urllib.parse.quote("🇷🇺 SPB Relay (VLESS)")
                q = f"security=reality&encryption=none&pbk={pbk}&headerType=none&fp=chrome&type=tcp&sni={sni}&sid={sid}"
                if flow:
                    q += f"&flow={flow}"
                results.append({"name": label, "port": port, "proto": "vless-reality", "uri": f"vless://{uid}@{relay_host}:{port}?{q}#{tag}"})

            elif port == 8444 and security == "reality":
                rs = stream.get("realitySettings") or {}
                sni = (rs.get("serverNames") or ["yandex.ru"])[0]
                sid = (rs.get("shortIds") or [""])[0]
                pbk = configured_pbk or _derive_reality_public_key(str(rs.get("privateKey") or ""))
                label = f"VLESS + Reality (RU SNI {sni})"
                tag = urllib.parse.quote("🇷🇺 SPB Relay 8444 (RU Reality)")
                q = f"security=reality&encryption=none&pbk={pbk}&headerType=none&fp=chrome&type=tcp&sni={sni}&sid={sid}"
                if flow:
                    q += f"&flow={flow}"
                results.append({"name": label, "port": port, "proto": "vless-reality-ru", "uri": f"vless://{uid}@{relay_host}:{port}?{q}#{tag}"})

            elif port == 8445 and security == "reality":
                rs = stream.get("realitySettings") or {}
                xhttp = stream.get("xhttpSettings") or stream.get("splithttpSettings") or {}
                sni = (rs.get("serverNames") or ["yandex.ru"])[0]
                sid = (rs.get("shortIds") or [""])[0]
                path = str(xhttp.get("path") or "/xhttp-relay")
                mode = str(xhttp.get("mode") or "auto")
                pbk = configured_pbk or _derive_reality_public_key(str(rs.get("privateKey") or ""))
                label = f"VLESS + XHTTP + Reality (RU SNI {sni}, {path})"
                tag = urllib.parse.quote("🇷🇺 SPB Relay 8445 (XHTTP)")
                q = (
                    f"security=reality&encryption=none&pbk={pbk}&fp=chrome&type=xhttp"
                    f"&path={urllib.parse.quote(path, safe='')}&mode={mode}&sni={sni}&sid={sid}"
                )
                results.append({"name": label, "port": port, "proto": "vless-xhttp-reality", "uri": f"vless://{uid}@{relay_host}:{port}?{q}#{tag}"})

            elif port == 8446 or (network == "ws" and listen in ("127.0.0.1", "localhost")):
                ws = stream.get("wsSettings") or {}
                path = str(ws.get("path") or "/vless-ws")
                label = f"VLESS + WS + TLS ({ws_host}:443, {path})"
                tag = urllib.parse.quote("🇷🇺 SPB Relay WS+TLS")
                q = (
                    f"security=tls&encryption=none&type=ws&host={ws_host}&sni={ws_host}"
                    f"&path={urllib.parse.quote(path, safe='')}&fp=chrome"
                )
                results.append({"name": label, "port": 443, "proto": "vless-ws-tls", "uri": f"vless://{uid}@{ws_host}:443?{q}#{tag}"})

            elif port == 8447 and security == "reality":
                rs = stream.get("realitySettings") or {}
                grpc = stream.get("grpcSettings") or {}
                sni = (rs.get("serverNames") or ["yandex.ru"])[0]
                sid = (rs.get("shortIds") or [""])[0]
                svc = str(grpc.get("serviceName") or "grpc-relay")
                pbk = configured_pbk or _derive_reality_public_key(str(rs.get("privateKey") or ""))
                label = f"VLESS + gRPC + Reality (RU SNI {sni}, {svc})"
                tag = urllib.parse.quote("🇷🇺 SPB Relay gRPC (VLESS)")
                q = (
                    f"security=reality&encryption=none&pbk={pbk}&fp=chrome&type=grpc"
                    f"&serviceName={urllib.parse.quote(svc, safe='')}&sni={sni}&sid={sid}"
                )
                results.append({"name": label, "port": port, "proto": "vless-grpc-reality", "uri": f"vless://{uid}@{relay_host}:{port}?{q}#{tag}"})

        elif proto == "trojan":
            clients = settings.get("clients") or []
            if not clients:
                continue
            pwd = str(clients[0].get("password") or "")
            if not pwd:
                continue
            if port == 8448 or (network == "ws" and listen in ("127.0.0.1", "localhost")):
                ws = stream.get("wsSettings") or {}
                path = str(ws.get("path") or "/trojan-ws")
                label = f"Trojan + WS + TLS ({ws_host}:443, {path})"
                tag = urllib.parse.quote("🇷🇺 SPB Relay WS+TLS (Trojan)")
                q = (
                    f"security=tls&type=ws&host={ws_host}&sni={ws_host}"
                    f"&path={urllib.parse.quote(path, safe='')}&fp=chrome"
                )
                results.append({"name": label, "port": 443, "proto": "trojan-ws-tls", "uri": f"trojan://{urllib.parse.quote(pwd, safe='')}@{ws_host}:443?{q}#{tag}"})

        elif proto == "shadowsocks" and port:
            method = str(settings.get("method") or "")
            password = str(settings.get("password") or "")
            if method and password:
                userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode("utf-8")).decode("ascii").rstrip("=")
                label = f"Shadowsocks ({method})"
                tag = urllib.parse.quote(f"🇷🇺 SPB Relay {port} (SS)")
                results.append({"name": label, "port": port, "proto": "shadowsocks", "uri": f"ss://{userinfo}@{relay_host}:{port}#{tag}"})

    # Optional 8th protocol: Hysteria2 relay from /etc/hysteria/config.yaml (no PyYAML dependency)
    hy2_cfg_path = Path("/etc/hysteria/config.yaml")
    if hy2_cfg_path.exists():
        try:
            hy2_text = hy2_cfg_path.read_text(encoding="utf-8", errors="replace")
            m_port = re.search(r"^\s*listen:\s*.*?:(\d+)\s*$", hy2_text, flags=re.MULTILINE)
            hy2_port = int(m_port.group(1)) if m_port else 8449
            m_auth = re.search(r"^\s*auth:\s*(?:\n[ \t]+.*)*?\n[ \t]+password:\s*[\"']?([^\s\"'#]+)[\"']?", hy2_text, flags=re.MULTILINE)
            m_obfs = re.search(r"^\s*salamander:\s*(?:\n[ \t]+.*)*?\n[ \t]+password:\s*[\"']?([^\s\"'#]+)[\"']?", hy2_text, flags=re.MULTILINE)
            hy2_pwd = m_auth.group(1) if m_auth else ""
            hy2_obfs = m_obfs.group(1) if m_obfs else ""
            if hy2_pwd:
                q = "sni=yandex.ru&insecure=1"
                if hy2_obfs:
                    q += f"&obfs=salamander&obfs-password={urllib.parse.quote(hy2_obfs, safe='')}"
                tag = urllib.parse.quote("🇷🇺 SPB Relay (Hysteria2)")
                results.append({
                    "name": "Hysteria2 + Salamander (RU SNI yandex.ru)",
                    "port": hy2_port,
                    "proto": "hysteria2-relay",
                    "uri": f"hysteria2://{urllib.parse.quote(hy2_pwd, safe='')}@{relay_host}:{hy2_port}/?{q}#{tag}",
                })
        except Exception as exc:
            logger.warning(f"Failed parsing /etc/hysteria/config.yaml: {exc}")

    return results


def get_vpn_stack_status(force: bool = False) -> Dict[str, Any]:
    """Collect live VPN cascade health with 30s in-memory cache (no secrets exposed)."""
    now = time.time()
    with _vpn_status_lock:
        if (
            not force
            and _vpn_status_cache["data"] is not None
            and (now - _vpn_status_cache["fetched_at"]) < VPN_STATUS_CACHE_TTL_SEC
        ):
            return dict(_vpn_status_cache["data"])

    # 1. Service states
    rc_relay, out_relay, _ = _run_cmd_short(["systemctl", "is-active", "xray.service"])
    relay_status = out_relay if rc_relay == 0 and out_relay else (out_relay or "unknown")

    rc_docker, out_docker, _ = _run_cmd_short(["docker", "inspect", "-f", "{{.State.Status}}", "xray"])
    docker_status = out_docker if rc_docker == 0 and out_docker else (out_docker or "unknown")

    rc_hy2, out_hy2, _ = _run_cmd_short(["systemctl", "is-active", "hysteria2-relay.service"])
    hy2_status = out_hy2 if rc_hy2 == 0 and out_hy2 else (out_hy2 or "inactive")

    # 2. Outbound auto-* tags from Docker xray config (tags only, zero secrets)
    auto_nodes: List[str] = []
    docker_cfg_path = Path("/root/xray/config.json")
    if docker_cfg_path.exists():
        try:
            d_cfg = json.loads(docker_cfg_path.read_text(encoding="utf-8"))
            for ob in d_cfg.get("outbounds", []):
                tag = str(ob.get("tag") or "")
                if tag.startswith("auto-"):
                    auto_nodes.append(tag)
        except Exception as exc:
            logger.warning(f"Failed reading docker xray outbound tags: {exc}")

    # 3. Probe local EU cascade proxy (127.0.0.1:1080)
    proxies = {"http": "http://127.0.0.1:1080", "https": "http://127.0.0.1:1080"}
    eu_exit: Dict[str, Any] = {"ok": False, "country": "", "city": "", "org": "", "latency_ms": None}
    t0 = time.monotonic()
    try:
        r_ip = requests.get("https://ipinfo.io/json", proxies=proxies, timeout=8)
        eu_exit["latency_ms"] = int((time.monotonic() - t0) * 1000)
        if r_ip.status_code == 200:
            info = r_ip.json()
            eu_exit["ok"] = True
            eu_exit["country"] = str(info.get("country") or "")
            eu_exit["city"] = str(info.get("city") or "")
            eu_exit["org"] = str(info.get("org") or "")
    except Exception as exc:
        eu_exit["error"] = type(exc).__name__

    tg_probe: Dict[str, Any] = {"ok": False, "status": None, "latency_ms": None}
    t1 = time.monotonic()
    try:
        r_tg = requests.get("https://api.telegram.org", proxies=proxies, timeout=8)
        tg_probe["latency_ms"] = int((time.monotonic() - t1) * 1000)
        tg_probe["status"] = r_tg.status_code
        tg_probe["ok"] = 200 <= r_tg.status_code < 500
    except Exception as exc:
        tg_probe["error"] = type(exc).__name__

    google_probe: Dict[str, Any] = {"ok": False, "status": None, "latency_ms": None}
    t2 = time.monotonic()
    try:
        r_gg = requests.get("https://oauthaccountmanager.googleapis.com", proxies=proxies, timeout=8)
        google_probe["latency_ms"] = int((time.monotonic() - t2) * 1000)
        google_probe["status"] = r_gg.status_code
        google_probe["ok"] = 200 <= r_gg.status_code < 500
    except Exception as exc:
        google_probe["error"] = type(exc).__name__

    # 4. Smart DNS cache summary (auto-warm safely if empty; no personal URLs/IPs)
    with _smartdns_cache_lock:
        sdns_empty = not _smartdns_cache.get("servers")
    if sdns_empty:
        try:
            fetch_e0f_smartdns_servers()
        except Exception as exc:
            logger.warning(f"Smart DNS cache warm-up failed: {exc}")
    with _smartdns_cache_lock:
        sdns_servers = list(_smartdns_cache.get("servers", []))
        sdns_fetched_at = float(_smartdns_cache.get("fetched_at", 0.0))
    sdns_regions = [str(s.get("region") or "") for s in sdns_servers if isinstance(s, dict) and s.get("region")]

    # 5. Profiles & extra protocol counts (NO tokens!)
    profiles = load_profiles()
    profile_list = []
    for p in profiles.values():
        if not isinstance(p, dict):
            continue
        p_tok = p.get("sub_token", "")
        p_info = profile_cache.get(p_tok, {})
        p_urls = get_sub_urls(p_tok) if p_tok else {"origin": "", "mihomo": ""}
        profile_list.append({
            "name": str(p.get("name") or ""),
            "total_nodes": int(p_info.get("total_count", 0)),
            "awg_count": int(p_info.get("awg_count", 0)),
            "sub_url": p_urls["origin"],
            "mihomo_url": p_urls["mihomo"],
        })

    extra_counts = {
        "awg": max((p["awg_count"] for p in profile_list), default=0),
        "tt": len(shared_proto_cache.get("tt", ([], []))[0]),
        "hy2": len(shared_proto_cache.get("hy2", ([], []))[0]),
    }

    data = {
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(now)),
        "relay": {"service": "xray.service", "status": relay_status, "ok": relay_status == "active"},
        "hysteria2_relay": {"service": "hysteria2-relay.service", "status": hy2_status, "ok": hy2_status == "active"},
        "docker_xray": {"container": "xray", "status": docker_status, "ok": docker_status == "running"},
        "eu_exit": eu_exit,
        "auto_nodes": {"count": len(auto_nodes), "tags": auto_nodes},
        "probes": {"telegram": tg_probe, "google_oauth": google_probe},
        "smartdns": {
            "cached_count": len(sdns_servers),
            "regions": sdns_regions,
            "fetched_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(sdns_fetched_at)) if sdns_fetched_at else "",
            "servers": [
                {
                    "name": str(s.get("name") or s.get("region") or ""),
                    "region": str(s.get("region") or ""),
                    "domain": str(s.get("domain") or ""),
                    "plainDns": str(s.get("plainDns") or ""),
                    "doh": str(s.get("doh") or ""),
                    "dot": str(s.get("dot") or ""),
                }
                for s in sdns_servers
                if isinstance(s, dict)
            ],
        },
        "profiles": profile_list,
        "extra_protocols": extra_counts,
        "relay_protocols": get_relay_protocol_links(),
        "rotating": _rotate_lock.locked(),
        "last_sync_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(last_sync_time)) if last_sync_time else "",
        "watchdog": {
            "last_ok": _watchdog_state["last_ok"],
            "last_reason": _watchdog_state["last_reason"],
            "last_check_at": (
                time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(_watchdog_state["last_check_at"]))
                if _watchdog_state["last_check_at"] else ""
            ),
        },
    }
    with _vpn_status_lock:
        _vpn_status_cache["fetched_at"] = now
        _vpn_status_cache["data"] = data
    return dict(data)


def rotate_all_extra_protocols(trigger: str = "web") -> Dict[str, Any]:
    """Safely rotate AWG configs and refresh extra protocol + Smart DNS caches."""
    if not _rotate_lock.acquire(blocking=False):
        return {
            "ok": False,
            "busy": True,
            "trigger": trigger,
            "message": "Ротация протоколов уже выполняется. Подождите завершения.",
        }

    try:
        env_vars = load_env()
        token = env_vars.get("EOF_TOKEN") or env_vars.get("PROFILE_1_EOF_TOKEN") or ""
        if not token:
            token = auto_login_e0f() or ""
        if not token:
            return {"ok": False, "trigger": trigger, "message": "Нет EOF_TOKEN для доступа к e0f.cx API."}

        headers = {"Authorization": f"Bearer {token}"}
        r_cfg = fetch_api_with_retry("wireguard/configs?scope=portal", headers=headers, max_retries=3, timeout=30)
        if r_cfg is None or r_cfg.status_code == 401:
            refreshed = auto_login_e0f()
            if refreshed:
                token = refreshed
                headers = {"Authorization": f"Bearer {token}"}
                r_cfg = fetch_api_with_retry("wireguard/configs?scope=portal", headers=headers, max_retries=3, timeout=30)

        if r_cfg is None or r_cfg.status_code != 200:
            code = getattr(r_cfg, "status_code", "ERR")
            return {
                "ok": False,
                "trigger": trigger,
                "message": f"Отменено: e0f.cx wireguard/configs?scope=portal вернул HTTP {code} (ничего не удалено).",
            }

        try:
            existing_cfgs = r_cfg.json()
        except Exception:
            return {
                "ok": False,
                "trigger": trigger,
                "message": "Отменено: некорректный JSON от wireguard/configs?scope=portal (ничего не удалено).",
            }

        if not isinstance(existing_cfgs, list):
            return {
                "ok": False,
                "trigger": trigger,
                "message": "Отменено: неожиданный формат списка AWG конфигов (ничего не удалено).",
            }

        deleted_awg = 0
        for item in existing_cfgs:
            if not isinstance(item, dict):
                continue
            cid = item.get("id")
            if not cid:
                continue
            try:
                rd = requests.delete(f"{API_BASE}/wireguard/configs/{cid}", headers=headers, timeout=15)
                if rd.status_code in (200, 204):
                    deleted_awg += 1
            except Exception as exc:
                logger.warning(f"Failed deleting AWG config id={cid}: {exc}")

        # Refresh Smart DNS cache (force=True) and run do_sync() to recreate AWG + refresh extra protocols
        with _smartdns_cache_lock:
            _smartdns_cache["fetched_at"] = 0.0
        sdns_servers = fetch_e0f_smartdns_servers(force_refresh=True)
        sync_res = do_sync()

        with _vpn_status_lock:
            _vpn_status_cache["fetched_at"] = 0.0

        prof_summary = [
            f"{p.get('name', '?')}: {p.get('nodes', 0)}"
            for p in (sync_res.get("profiles") or [])
            if isinstance(p, dict)
        ]
        msg = (
            f"Ротация протоколов ({trigger}) завершена: "
            f"удалено AWG={deleted_awg}, обновлены профили [{', '.join(prof_summary)}], "
            f"Smart DNS узлов={len(sdns_servers)}."
        )
        bot_token = env_vars.get("TELEGRAM_BOT_TOKEN") or ""
        chat_id = env_vars.get("TELEGRAM_CHAT_ID") or env_vars.get("TELEGRAM_OWNER_ID") or ""
        if bot_token and chat_id:
            send_telegram_alert(bot_token, chat_id, f"♻️ <b>{msg}</b>")

        return {
            "ok": True,
            "trigger": trigger,
            "deleted_awg": deleted_awg,
            "refreshed_profiles": sync_res.get("profiles") or [],
            "smartdns_servers": len(sdns_servers),
            "message": msg,
        }
    except Exception as exc:
        logger.exception(f"Error in rotate_all_extra_protocols: {exc}")
        return {"ok": False, "trigger": trigger, "message": f"Ошибка ротации: {exc}"}
    finally:
        _rotate_lock.release()


def execute_vpn_action(action: str, trigger: str = "web") -> Dict[str, Any]:
    """Execute dashboard/control action safely."""
    import subprocess
    act = (action or "").strip().lower()
    if act == "check_nodes":
        run_script = BASE_DIR / "run.sh"
        if not run_script.exists():
            return {"ok": False, "action": act, "message": "Скрипт run.sh не найден."}
        subprocess.Popen(["bash", str(run_script)], cwd=str(BASE_DIR))
        return {"ok": True, "action": act, "message": "Запущена перепроверка EU-нод (run.sh) в фоне."}

    if act == "rotate_protocols":
        if _rotate_lock.locked():
            return {"ok": False, "busy": True, "action": act, "message": "Ротация уже выполняется."}
        threading.Thread(target=rotate_all_extra_protocols, args=(trigger,), daemon=True).start()
        return {"ok": True, "action": act, "message": "Ротация AWG и доп. протоколов запущена в фоне. Отчёт придёт в Telegram."}

    if act == "restart_relay":
        rc, _, err = _run_cmd_short(["systemctl", "restart", "xray.service"], timeout=15)
        with _vpn_status_lock:
            _vpn_status_cache["fetched_at"] = 0.0
        if rc == 0:
            return {"ok": True, "action": act, "message": "SPB Relay (xray.service) перезапущен."}
        return {"ok": False, "action": act, "message": f"Ошибка перезапуска xray.service: {err}"}

    if act == "restart_xray":
        rc, _, err = _run_cmd_short(["docker", "restart", "xray"], timeout=20)
        with _vpn_status_lock:
            _vpn_status_cache["fetched_at"] = 0.0
        if rc == 0:
            return {"ok": True, "action": act, "message": "Контейнер Docker xray перезапущен."}
        return {"ok": False, "action": act, "message": f"Ошибка перезапуска docker xray: {err}"}

    if act == "refresh_smartdns":
        try:
            servers = fetch_e0f_smartdns_servers(force_refresh=True)
            with _vpn_status_lock:
                _vpn_status_cache["fetched_at"] = 0.0
            regions = sorted({str(s.get("region") or "") for s in servers if isinstance(s, dict) and s.get("region")})
            return {"ok": True, "action": act, "message": f"Smart DNS обновлён: {len(servers)} узлов ({', '.join(regions)})."}
        except Exception as exc:
            return {"ok": False, "action": act, "message": f"Ошибка обновления Smart DNS: {exc}"}

    return {"ok": False, "action": act, "message": f"Неизвестное действие: {act}"}


def vpn_watchdog_worker(interval_seconds: int = 300):
    """Monitor xray.service + EU cascade egress every 5 min with 30-min alert cooldown."""
    logger.info(f"VPN watchdog worker started (interval: {interval_seconds}s).")
    cooldown_sec = 1800
    time.sleep(30)
    while True:
        try:
            st = get_vpn_stack_status(force=True)
            relay_ok = bool(st["relay"]["ok"])
            eu_ok = bool(st["eu_exit"]["ok"])
            country = str(st["eu_exit"].get("country") or "")
            tg_ok = bool(st["probes"]["telegram"]["ok"])

            restarted_relay = False
            if not relay_ok:
                logger.warning("Watchdog: xray.service is not active, attempting one restart...")
                rc, _, _ = _run_cmd_short(["systemctl", "restart", "xray.service"], timeout=15)
                restarted_relay = (rc == 0)
                time.sleep(3)
                st = get_vpn_stack_status(force=True)
                relay_ok = bool(st["relay"]["ok"])
                eu_ok = bool(st["eu_exit"]["ok"])
                country = str(st["eu_exit"].get("country") or "")
                tg_ok = bool(st["probes"]["telegram"]["ok"])

            reasons = []
            if not relay_ok:
                reasons.append(f"xray.service={st['relay']['status']}")
            if not eu_ok:
                reasons.append("EU proxy (127.0.0.1:1080) недоступен")
            elif country.upper() == "RU":
                reasons.append("EU-выход откатился на RU IP!")
            if not tg_ok:
                reasons.append("api.telegram.org недоступен через 127.0.0.1:1080")

            now = time.time()
            is_healthy = len(reasons) == 0
            reason_text = "; ".join(reasons)
            _watchdog_state["last_check_at"] = now
            _watchdog_state["last_ok"] = is_healthy
            _watchdog_state["last_reason"] = reason_text

            env_vars = load_env()
            enable_local_tg = env_vars.get("ENABLE_SUB_TG_BOT", "true").lower() in ("true", "1", "yes")
            bot_token = (env_vars.get("TELEGRAM_BOT_TOKEN") or "") if enable_local_tg else ""
            chat_id = env_vars.get("TELEGRAM_CHAT_ID") or env_vars.get("TELEGRAM_OWNER_ID") or ""

            if not is_healthy:
                if (not _watchdog_state["failing"]) or (now - _watchdog_state["last_alert_at"] >= cooldown_sec):
                    note = "\n↻ Попытка автоперезапуска xray.service выполнена." if restarted_relay else ""
                    if bot_token and chat_id:
                        send_telegram_alert(
                            bot_token,
                            chat_id,
                            f"🚨 <b>VPN Watchdog: сбой каскада</b>\n{reason_text}{note}",
                        )
                    _watchdog_state["last_alert_at"] = now
                _watchdog_state["failing"] = True
            else:
                if _watchdog_state["failing"]:
                    if bot_token and chat_id:
                        city = st["eu_exit"].get("city") or ""
                        lat = st["probes"]["telegram"].get("latency_ms")
                        send_telegram_alert(
                            bot_token,
                            chat_id,
                            f"✅ <b>VPN Watchdog: восстановлено</b>\n"
                            f"SPB Relay: active | EU exit: {country} ({city}) | TG: {lat} ms",
                        )
                _watchdog_state["failing"] = False
        except Exception as exc:
            logger.error(f"Watchdog loop error: {exc}")
        time.sleep(interval_seconds)


def build_dashboard_html() -> str:
    """Self-contained dark responsive VPN dashboard HTML (zero external CDNs)."""
    return """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VPN Cascade Dashboard</title>
<style>
  :root{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--ok:#3fb950;--bad:#f85149;--warn:#d29922;--btn:#21262d;--accent:#2f81f7}
  *{box-sizing:border-box}
  body{margin:0;padding:20px;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;line-height:1.45}
  .wrap{max-width:980px;margin:0 auto}
  header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:18px}
  h1{margin:0;font-size:20px}
  .sub{color:var(--muted);font-size:13px}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-bottom:18px}
  .card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px}
  .label{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;margin-bottom:8px}
  .val{font-size:18px;font-weight:600;margin-bottom:6px;display:flex;align-items:center;gap:8px}
  .dot{width:10px;height:10px;border-radius:50%;display:inline-block;background:var(--warn)}
  .dot.ok{background:var(--ok)}.dot.bad{background:var(--bad)}
  .meta{font-size:13px;color:var(--muted)}
  .actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:8px}
  button{background:var(--btn);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:10px 14px;font-size:14px;cursor:pointer;transition:.15s}
  button:hover{border-color:var(--accent)}
  button:disabled{opacity:.55;cursor:not-allowed}
  button.primary{background:#1f6feb;border-color:#388bfd}
  table{width:100%;border-collapse:collapse;font-size:14px}
  th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--border)}
  th{color:var(--muted);font-weight:500}
  .toast{position:fixed;bottom:20px;right:20px;background:var(--card);border:1px solid var(--accent);border-radius:10px;padding:12px 16px;max-width:360px;font-size:14px;display:none;box-shadow:0 8px 24px rgba(0,0,0,.4)}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>VPN Cascade Dashboard</h1>
      <div class="sub" id="updated">Загрузка...</div>
    </div>
    <button onclick="loadStatus(true)">Обновить</button>
  </header>

  <div class="grid">
    <div class="card">
      <div class="label">SPB Relay (xray.service)</div>
      <div class="val"><span class="dot" id="relayDot"></span><span id="relayVal">—</span></div>
      <div class="meta" id="dockerMeta">Docker xray: —</div>
    </div>
    <div class="card">
      <div class="label">EU Cascade Exit (127.0.0.1:1080)</div>
      <div class="val"><span class="dot" id="euDot"></span><span id="euVal">—</span></div>
      <div class="meta" id="euMeta">—</div>
    </div>
    <div class="card">
      <div class="label">e0f.cx Smart DNS</div>
      <div class="val"><span class="dot" id="sdnsDot"></span><span id="sdnsVal">—</span></div>
      <div class="meta" id="sdnsMeta">—</div>
    </div>
    <div class="card">
      <div class="label">Доп. протоколы / Watchdog</div>
      <div class="val"><span class="dot" id="wdDot"></span><span id="wdVal">—</span></div>
      <div class="meta" id="extraMeta">—</div>
    </div>
  </div>

  <div class="card" style="margin-bottom:18px">
    <div class="label">Управление</div>
    <div class="actions">
      <button class="primary" onclick="doAction('check_nodes','Перепроверить EU-ноды (run.sh)?')">Перепроверить EU-ноды</button>
      <button onclick="doAction('refresh_smartdns','Обновить список e0f.cx Smart DNS?')">Обновить Smart DNS</button>
      <button onclick="doAction('rotate_protocols','Заменить все AWG и обновить доп. протоколы?')">Заменить все доп. протоколы</button>
      <button onclick="doAction('restart_relay','Перезапустить SPB Relay (xray.service)?')">Перезапустить SPB Relay</button>
      <button onclick="doAction('restart_xray','Перезапустить Docker Xray?')">Перезапустить Docker Xray</button>
    </div>
  </div>

  <div class="card" style="margin-bottom:18px">
    <div class="label">e0f.cx Smart DNS (актуальные адреса)</div>
    <table>
      <thead><tr><th>Регион</th><th>Копировать</th></tr></thead>
      <tbody id="smartDnsBody"><tr><td colspan="2" class="meta">—</td></tr></tbody>
    </table>
  </div>

  <div class="card" style="margin-bottom:18px">
    <div class="label">Протоколы SPB Relay</div>
    <table>
      <thead><tr><th>Протокол</th><th>Порт</th><th>Импорт в Shadowrocket</th></tr></thead>
      <tbody id="relayProtoBody"><tr><td colspan="3" class="meta">—</td></tr></tbody>
    </table>
  </div>

  <div class="card">
    <div class="label">Профили подписок</div>
    <table>
      <thead><tr><th>Профиль</th><th>Узлы / AWG</th><th>Ссылки</th></tr></thead>
      <tbody id="profilesBody"><tr><td colspan="3" class="meta">—</td></tr></tbody>
    </table>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
window.__relayLinks = {};
window.__sdnsLinks = {};
window.__profLinks = {};
function toast(msg, ok=true){
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.borderColor = ok ? "#3fb950" : "#f85149";
  el.style.display = "block";
  clearTimeout(window.__t);
  window.__t = setTimeout(()=>{el.style.display="none";}, 5000);
}
function setDot(id, ok){
  const el = document.getElementById(id);
  el.className = "dot " + (ok === true ? "ok" : ok === false ? "bad" : "");
}
async function copyText(val, label){
  if(!val){ toast("Значение пусто", false); return; }
  try{
    if(navigator.clipboard && navigator.clipboard.writeText){
      await navigator.clipboard.writeText(val);
    } else {
      const ta = document.createElement("textarea");
      ta.value = val;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    toast((label || "Ссылка") + " скопировано!", true);
  }catch(e){
    toast("Не удалось скопировать: " + e.message, false);
  }
}
async function copyRelayUri(idx){
  return copyText(window.__relayLinks[idx] || "", "Ссылка");
}
async function copySdns(key, label){
  return copyText(window.__sdnsLinks[key] || "", label);
}
async function copySdnsBtn(el){
  return copySdns(el.getAttribute("data-sdns"), el.getAttribute("data-lbl"));
}
async function copyProfBtn(el){
  return copyText(window.__profLinks[el.getAttribute("data-prof")] || "", el.getAttribute("data-lbl"));
}
function esc(s){
  return String(s||"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}
async function loadStatus(force=false){
  try{
    const u = "/api/dashboard-status" + (force ? "?force=1" : "");
    const r = await fetch(u, {cache:"no-store", credentials:"same-origin"});
    if(!r.ok){ toast("Ошибка статуса: HTTP " + r.status, false); return; }
    const d = await r.json();
    document.getElementById("updated").textContent = "Обновлено: " + d.updated_at + (d.last_sync_at ? " | Синк e0f: " + d.last_sync_at : "");
    setDot("relayDot", d.relay.ok);
    document.getElementById("relayVal").textContent = d.relay.status;
    document.getElementById("dockerMeta").textContent = "Docker xray: " + d.docker_xray.status + " | Hy2 Relay: " + ((d.hysteria2_relay && d.hysteria2_relay.status) || "—") + " | auto-нод: " + d.auto_nodes.count;
    const euOk = d.eu_exit.ok && d.eu_exit.country !== "RU";
    setDot("euDot", euOk);
    document.getElementById("euVal").textContent = d.eu_exit.ok ? (d.eu_exit.country + " " + d.eu_exit.city) : "Недоступен";
    document.getElementById("euMeta").textContent = "TG: " + (d.probes.telegram.latency_ms ?? "—") + " ms | Google TLS: " + (d.probes.google_oauth.ok ? "OK" : "ERR") + (d.eu_exit.org ? " | " + d.eu_exit.org : "");
    setDot("sdnsDot", d.smartdns.cached_count > 0);
    document.getElementById("sdnsVal").textContent = d.smartdns.cached_count + " узлов";
    document.getElementById("sdnsMeta").textContent = d.smartdns.regions.length ? d.smartdns.regions.join(", ") : "Кэш пуст";
    setDot("wdDot", d.watchdog.last_ok);
    document.getElementById("wdVal").textContent = d.watchdog.last_ok === true ? "OK" : d.watchdog.last_ok === false ? "Сбой" : "Ожидание";
    const ex = d.extra_protocols || {};
    document.getElementById("extraMeta").textContent = "AWG: " + (ex.awg||0) + " | TT: " + (ex.tt||0) + " | Hy2: " + (ex.hy2||0);
    const sList = (d.smartdns && d.smartdns.servers) || [];
    window.__sdnsLinks = {};
    document.getElementById("smartDnsBody").innerHTML = sList.map((s, i) => {
      const btns = [];
      if(s.doh){ window.__sdnsLinks["doh"+i] = s.doh; btns.push("<button data-sdns='doh"+i+"' data-lbl='DoH' onclick='copySdnsBtn(this)'>DoH</button>"); }
      if(s.plainDns){ window.__sdnsLinks["ip"+i] = s.plainDns; btns.push("<button data-sdns='ip"+i+"' data-lbl='IP' onclick='copySdnsBtn(this)'>IP</button>"); }
      if(s.dot){ window.__sdnsLinks["dot"+i] = s.dot; btns.push("<button data-sdns='dot"+i+"' data-lbl='DoT' onclick='copySdnsBtn(this)'>DoT</button>"); }
      return "<tr><td>" + esc(s.region || s.name) + "</td><td style='display:flex;gap:6px;flex-wrap:wrap'>" + btns.join("") + "</td></tr>";
    }).join("") || "<tr><td colspan='2' class='meta'>Кэш пуст — нажмите «Обновить Smart DNS»</td></tr>";
    const rp = d.relay_protocols || [];
    window.__relayLinks = {};
    rp.forEach((x, i) => { window.__relayLinks[i] = x.uri; });
    document.getElementById("relayProtoBody").innerHTML = rp.map((x, i) =>
      "<tr><td>" + esc(x.name) + "</td><td>" + esc(x.port) + "</td><td><button onclick='copyRelayUri(" + i + ")'>Копировать</button></td></tr>"
    ).join("") || "<tr><td colspan='3' class='meta'>Конфиг SPB Relay не найден</td></tr>";
    const tb = document.getElementById("profilesBody");
    window.__profLinks = {};
    tb.innerHTML = (d.profiles || []).map((p, i) => {
      const btns = [];
      if(p.sub_url){ window.__profLinks["sub"+i] = p.sub_url; btns.push("<button data-prof='sub"+i+"' data-lbl='Sub' onclick='copyProfBtn(this)'>Sub</button>"); }
      if(p.mihomo_url){ window.__profLinks["mh"+i] = p.mihomo_url; btns.push("<button data-prof='mh"+i+"' data-lbl='Mihomo' onclick='copyProfBtn(this)'>Mihomo</button>"); }
      return "<tr><td>" + esc(p.name) + "</td><td>" + p.total_nodes + " / " + p.awg_count + "</td><td style='display:flex;gap:6px;flex-wrap:wrap'>" + btns.join("") + "</td></tr>";
    }).join("") || "<tr><td colspan='3' class='meta'>Нет профилей</td></tr>";
  }catch(e){
    toast("Сбой запроса статуса: " + e.message, false);
  }
}
async function doAction(action, confirmText){
  if(!confirm(confirmText)) return;
  try{
    const r = await fetch("/api/action", {
      method: "POST",
      headers: {"Content-Type":"application/json"},
      credentials: "same-origin",
      body: JSON.stringify({action}),
      cache: "no-store"
    });
    const d = await r.json().catch(()=>({message:"HTTP " + r.status}));
    toast(d.message || ("HTTP " + r.status), Boolean(d.ok));
    setTimeout(()=>loadStatus(true), 2000);
  }catch(e){
    toast("Ошибка действия: " + e.message, false);
  }
}
loadStatus(false);
setInterval(()=>loadStatus(false), 30000);
</script>
</body>
</html>
"""


def load_profiles() -> dict:
    """Loads profiles from JSON, initializes default profile 'Xan' if empty"""
    if PROFILES_FILE.exists():
        try:
            with open(PROFILES_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Error reading {PROFILES_FILE}: {e}")

    # Initialize default profile Xan
    env_vars = load_env()
    default_sub = env_vars.get("SECRET_TOKEN", "default_secret")
    initial = {
        "Xan": {
            "name": "Xan",
            "sub_token": default_sub,
            "created_at": int(time.time())
        }
    }
    save_profiles(initial)
    return initial


def save_profiles(profiles: dict):
    with open(PROFILES_FILE, "w", encoding="utf-8") as f:
        json.dump(profiles, f, indent=2, ensure_ascii=False)


def get_flag(country_code: str) -> str:
    if len(country_code) == 2:
        return chr(127397 + ord(country_code[0].upper())) + chr(127397 + ord(country_code[1].upper())) + " "
    return ""


# =====================================================================
# TrustTunnel DeepLink Encoder (TLV + Varint binary format)
# =====================================================================
def varint_encode(val: int) -> bytes:
    if val < 0:
        raise ValueError("Invalid varint")
    if val <= 63:
        return bytes([val & 63])
    elif val <= 16383:
        return bytes([(val >> 8 & 63) | 64, val & 255])
    elif val <= 1073741823:
        return bytes([
            (val >> 24 & 63) | 128,
            val >> 16 & 255,
            val >> 8 & 255,
            val & 255
        ])
    else:
        res = bytearray(8)
        for i in range(7, -1, -1):
            res[i] = (val >> ((7 - i) * 8)) & 255
        res[0] = (res[0] & 63) | 192
        return bytes(res)


def tlv_bytes(tag: int, data: bytes) -> bytes:
    return varint_encode(tag) + varint_encode(len(data)) + data


def tlv_str(tag: int, val: str) -> bytes:
    return tlv_bytes(tag, val.encode('utf-8'))


def tlv_varint(tag: int, val: int) -> bytes:
    return tlv_bytes(tag, varint_encode(val))


def generate_tt_link(hostname: str, addresses: list, username: str, password: str,
                     custom_sni: str = "", name: str = "", version: int = 1) -> str:
    chunks = []
    if version > 0:
        chunks.append(tlv_varint(0, version))
    chunks.append(tlv_str(1, hostname))
    for addr in addresses:
        chunks.append(tlv_str(2, addr))
    chunks.append(tlv_str(5, username))
    chunks.append(tlv_str(6, password))
    if custom_sni:
        chunks.append(tlv_str(3, custom_sni))
    if name:
        chunks.append(tlv_str(12, name))
        
    payload = b"".join(chunks)
    b64 = base64.b64encode(payload).decode('ascii').replace('+', '-').replace('/', '_').rstrip('=')
    return f"tt://?{b64}"


# =====================================================================
# INI Parsing & AmneziaWG URI Formatting
# =====================================================================
def parse_ini(text: str) -> dict:
    data = {}
    section = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1].lower()
            data[section] = {}
        elif '=' in line and section:
            k, v = line.split('=', 1)
            data[section][k.strip().lower()] = v.strip()
    return data


def config_to_wireguard_node(conf_text: str, server_name: str, country_code: str = "",
                             server_id: str = "", profile_name: str = "") -> dict:
    d = parse_ini(conf_text)
    iface = d.get('interface', {})
    peer = d.get('peer', {})

    endpoint = peer.get('endpoint', '')
    pubkey = peer.get('publickey', '')
    privkey = iface.get('privatekey', '')
    psk = peer.get('presharedkey', '')
    ip = iface.get('address', '').replace('/32', '')
    mtu = iface.get('mtu', '1280')
    dns = iface.get('dns', '77.88.8.1').replace(' ', '')
    keepalive = peer.get('persistentkeepalive', '')

    obfs_dict = {}
    standard_keys = {'privatekey', 'address', 'dns', 'mtu'}
    has_obfs = False

    for k, v in iface.items():
        if k not in standard_keys and v:
            has_obfs = True
            clean_k = AWG_KEY_MAP.get(k, k)
            val = str(v)
            if clean_k == 'random_trailers':
                val = 'true' if val.lower() in ('on', 'true', '1', 'yes') else 'false'
            obfs_dict[clean_k] = val

    flag = get_flag(country_code)

    base_name = server_name
    ep_port = endpoint.rsplit(':', 1)[-1] if ':' in endpoint else ''
    if server_id == '62' or (country_code.upper() == 'RU' and has_obfs):
        suffix = f" #{server_id}" if server_id else ""
        port_sfx = f" :{ep_port}" if ep_port else ""
        base_name = f"Russia SPB (AWG{suffix}{port_sfx})"
    elif server_id == '61' or (country_code.upper() == 'RU' and not has_obfs):
        suffix = f" #{server_id}" if server_id else ""
        port_sfx = f" :{ep_port}" if ep_port else ""
        base_name = f"Russia SPB (WG{suffix}{port_sfx})"

    p_prefix = f"[{profile_name}] " if profile_name else ""
    tag = f"{flag}{p_prefix}{base_name}"

    params = {
        'publicKey': pubkey,
        'privateKey': privkey,
    }
    if psk:
        params['presharedKey'] = psk
    params['ip'] = ip
    params['mtu'] = mtu
    params['dns'] = dns
    params['udp'] = '1'
    if keepalive:
        params['keepalive'] = keepalive

    if obfs_dict:
        params['obfs'] = 'amneziawg'
        params['obfsParam'] = json.dumps(obfs_dict, separators=(',', ':'))

    if country_code:
        params['flag'] = country_code.upper()

    query = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
    clean_uri = f"wg://{endpoint}?{query}#{urllib.parse.quote(tag)}"

    return {
        'clean_uri': clean_uri,
        'tag': tag,
        'has_obfs': has_obfs,
        'endpoint': endpoint,
        'server_id': server_id
    }


def get_telegram_proxies() -> dict:
    raw = (os.getenv("TELEGRAM_PROXY") or "http://127.0.0.1:1080").strip().strip(' "\'\\')
    if raw and raw.lower() not in ("none", "direct", "off", "false", ""):
        return {"http": raw, "https": raw}
    return None


def send_telegram_alert(bot_token: str, chat_id: str, message: str):
    if not bot_token or not chat_id:
        return
    try:
        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        payload = {
            "chat_id": chat_id,
            "text": message,
            "parse_mode": "HTML",
            "disable_web_page_preview": True
        }
        requests.post(url, json=payload, timeout=10, proxies=get_telegram_proxies())
    except Exception as e:
        logger.warning(f"Telegram alert error: {e}")


# =====================================================================
# Shared Protocol Fetching (Mieru, TrustTunnel, Hysteria2, NaiveProxy)
# =====================================================================
def fetch_mieru_nodes(headers: dict) -> tuple:
    global shared_proto_cache
    cached_nodes, cached_servers = shared_proto_cache.get("mieru", ([], []))
    try:
        r = fetch_api_with_retry("mieru/config", headers=headers, max_retries=3)
        if r is not None and r.status_code == 200:
            data = r.json()
            username = data.get('username')
            password = data.get('password')
            servers = data.get('servers', [])
            nodes = []
            for s in servers:
                name = s.get('name', 'Server')
                ip = s.get('ip')
                port = s.get('port', 2090)
                profile_name = f"EOFVPN+{name}"
                query = urllib.parse.urlencode({
                    'udp': '1',
                    'port': str(port),
                    'profile': profile_name
                })
                flag = get_flag(s.get('countryCode', ''))
                tag = f"{flag}EOFVPN {name} (Mieru)"
                link = f"mierus://{username}:{password}@{ip}?{query}#{urllib.parse.quote(tag)}"
                nodes.append(link)
            shared_proto_cache["mieru"] = (nodes, servers)
            save_shared_proto_cache_to_disk()
            return nodes, servers, True
        else:
            status = r.status_code if r else "no response"
            logger.warning(f"Failed fetching Mieru ({status}). Preserving {len(cached_nodes)} cached nodes.")
            return cached_nodes, cached_servers, False
    except Exception as e:
        logger.error(f"Error fetching Mieru: {e}")
        return cached_nodes, cached_servers, False


def fetch_trusttunnel_nodes(headers: dict) -> tuple:
    global shared_proto_cache
    cached_nodes, cached_servers = shared_proto_cache.get("tt", ([], []))
    try:
        r = fetch_api_with_retry("trusttunnel/config", headers=headers, max_retries=3)
        if r is not None and r.status_code == 200:
            data = r.json()
            username = data.get('username')
            password = data.get('password')
            servers = data.get('servers', [])
            nodes = []
            for s in servers:
                name = s.get('name', 'Server')
                ip = s.get('ip')
                port = s.get('port', 443)
                domain = s.get('domain', '')
                flag = get_flag(s.get('countryCode', ''))
                tt_name = f"{flag}EOFVPN {name} (TrustTunnel)"
                link = generate_tt_link(
                    hostname=ip,
                    addresses=[f"{ip}:{port}"],
                    username=username,
                    password=password,
                    custom_sni=domain,
                    name=tt_name,
                    version=1
                )
                nodes.append(link)
            shared_proto_cache["tt"] = (nodes, servers)
            save_shared_proto_cache_to_disk()
            return nodes, servers, True
        else:
            status = r.status_code if r else "no response"
            logger.warning(f"Failed fetching TrustTunnel ({status}). Preserving {len(cached_nodes)} cached nodes.")
            return cached_nodes, cached_servers, False
    except Exception as e:
        logger.error(f"Error fetching TrustTunnel: {e}")
        return cached_nodes, cached_servers, False


def fetch_hysteria2_nodes(headers: dict) -> tuple:
    global shared_proto_cache
    cached_nodes, cached_servers = shared_proto_cache.get("hy2", ([], []))
    try:
        r = fetch_api_with_retry("hysteria2/subscription", headers=headers, max_retries=3)
        if r is not None and r.status_code == 200:
            data = r.json()
            country_flags = {
                "Czech": "🇨🇿",
                "Germany": "🇩🇪",
                "Israel": "🇮🇱",
                "USA": "🇺🇸"
            }
            servers = data.get('servers', [])
            nodes = []
            for link in data.get('links', []):
                if '#' in link:
                    base_part, raw_tag = link.split('#', 1)
                    tag_name = urllib.parse.unquote(raw_tag)
                    if not any(s.get('name') == tag_name for s in servers):
                        servers.append({'name': tag_name})
                    flag = ""
                    for k, f in country_flags.items():
                        if k.lower() in tag_name.lower():
                            flag = f + " "
                            break
                    new_tag = f"{flag}EOFVPN {tag_name} (Hysteria2)"
                    nodes.append(f"{base_part}#{urllib.parse.quote(new_tag)}")
                else:
                    nodes.append(link)
            shared_proto_cache["hy2"] = (nodes, servers)
            save_shared_proto_cache_to_disk()
            return nodes, servers, True
        else:
            status = r.status_code if r else "no response"
            logger.warning(f"Failed fetching Hysteria2 ({status}). Preserving {len(cached_nodes)} cached nodes.")
            return cached_nodes, cached_servers, False
    except Exception as e:
        logger.error(f"Error fetching Hysteria2: {e}")
        return cached_nodes, cached_servers, False


def fetch_naive_nodes(headers: dict) -> tuple:
    global shared_proto_cache
    cached_nodes, cached_servers = shared_proto_cache.get("naive", ([], []))
    try:
        r = fetch_api_with_retry("naiveproxy/subscription", headers=headers, max_retries=3)
        if r is not None and r.status_code == 200:
            data = r.json()
            servers = data.get('servers', [])
            nodes = []
            for s in servers:
                link = s.get('link', '')
                m = re.match(r"^(?:naive\+)?https?://([^#]+)(?:#(.*))?$", link)
                if not m:
                    continue
                auth = m.group(1)
                b64_auth = base64.b64encode(auth.encode('utf-8')).decode('ascii').rstrip('=')
                flag = get_flag(s.get('countryCode', ''))
                name = s.get('name', 'Server')
                tag = f"{flag}EOFVPN {name} (Naive)"
                formatted_link = f"https://{b64_auth}#{urllib.parse.quote(tag)}"
                nodes.append(formatted_link)
            shared_proto_cache["naive"] = (nodes, servers)
            save_shared_proto_cache_to_disk()
            try:
                import subprocess
                subprocess.Popen(["/usr/bin/python3", "/root/scripts/n8n_proxy_watchdog.py"])
            except Exception as _e:
                logger.error(f"Failed to trigger proxy watchdog: {_e}")
            return nodes, servers, True
        else:
            status = r.status_code if r else "no response"
            logger.warning(f"Failed fetching NaiveProxy ({status}). Preserving {len(cached_nodes)} cached nodes.")
            return cached_nodes, cached_servers, False
    except Exception as e:
        logger.error(f"Error fetching NaiveProxy: {e}")
        return cached_nodes, cached_servers, False


# =====================================================================
# Profile AWG Synchronization (Single Account - Multi Config Names)
# =====================================================================
def sync_profile_awg(headers: dict, profile_name: str, awg_servers: list, all_configs: list,
                     create_missing: bool = True, tg_token: str = None, tg_chat: str = None) -> tuple:
    """
    Returns (uris, created_count, warnings).
    Matches ONLY configs where name == profile_name.
    NEVER deletes any configs.
    """
    profile_configs = [c for c in all_configs if c.get('name') == profile_name]
    config_by_server = {}
    for c in profile_configs:
        csid = str(c.get('serverId'))
        prev = config_by_server.get(csid)
        if prev is None:
            config_by_server[csid] = c
        else:
            prev_key = (bool(prev.get('isActive', True)), prev.get('createdAt', ''))
            cur_key = (bool(c.get('isActive', True)), c.get('createdAt', ''))
            if cur_key > prev_key:
                config_by_server[csid] = c

    uris = []
    created_count = 0
    warnings = []

    for s in awg_servers:
        sid = str(s['id'])
        sname = s.get('name', f"Server {sid}")
        country_code = s.get('countryCode', '')

        conf_to_use = None
        if sid in config_by_server:
            c = config_by_server[sid]
            conf_to_use = c.get('config') or c.get('configLegacy')
        elif create_missing:
            if len(all_configs) == 0 and (s.get('userStandaloneConfigsCount', 0) > 0 or s.get('userHasActiveConfig')):
                logger.warning(f"[{profile_name}] Safety guard: all_configs is empty while '{sname}' reports standalone={s.get('userStandaloneConfigsCount', 0)}/active={s.get('userHasActiveConfig')}. Skipping creation.")
                continue
            used = s.get('userCreationsUsed', 0)
            lim = s.get('userCreationsLimit', 5)
            if used < lim:
                logger.info(f"[{profile_name}] Creating AWG config on '{sname}' ({sid})...")
                try:
                    res = requests.post(
                        f"{API_BASE}/wireguard/configs",
                        headers=headers,
                        json={"serverId": sid, "name": profile_name},
                        timeout=10
                    )
                    if res.status_code in (200, 201):
                        new_c = res.json()
                        conf_to_use = new_c.get('config') or new_c.get('configLegacy')
                        created_count += 1
                        all_configs.append(new_c)
                        config_by_server[sid] = new_c
                        # Update slot tracking
                        s['userCreationsUsed'] = used + 1
                        logger.info(f"[{profile_name}] Config created on '{sname}'")
                    else:
                        logger.warning(f"[{profile_name}] Creation failed on '{sname}': {res.text}")
                except Exception as ex:
                    logger.error(f"[{profile_name}] Creation error on '{sname}': {ex}")
            else:
                warn_msg = f"⚠️ Для профиля <b>{profile_name}</b> на сервере <b>{sname}</b> нет свободных слотов ({used}/{lim})."
                warnings.append(warn_msg)
                logger.warning(f"[{profile_name}] {warn_msg}")

        if conf_to_use:
            node = config_to_wireguard_node(conf_to_use, sname, country_code, sid, profile_name=profile_name)
            if node['has_obfs']:
                uris.append(node['clean_uri'])

    return uris, created_count, warnings


def do_sync() -> dict:
    global profile_cache, last_sync_time
    with sync_lock:
        env_vars = load_env()
        token = env_vars.get("EOF_TOKEN") or env_vars.get("PROFILE_1_EOF_TOKEN")
        tg_token = env_vars.get("TELEGRAM_BOT_TOKEN")
        tg_chat = env_vars.get("TELEGRAM_CHAT_ID")

        if not token:
            logger.info("EOF_TOKEN not configured or empty, attempting auto-login...")
            token = auto_login_e0f()

        if not token:
            logger.error("EOF_TOKEN not configured and auto-login failed!")
            load_profile_cache_from_disk()
            return {"error": "EOF_TOKEN not configured"}

        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }

        # 1. Fetch servers and user configs
        try:
            r_srv = fetch_api_with_retry("wireguard/servers", headers=headers, max_retries=3, timeout=15)
            if r_srv is not None and r_srv.status_code == 401:
                logger.info("e0f.cx returned 401 on servers, attempting auto-login refresh...")
                new_token = auto_login_e0f()
                if new_token:
                    token = new_token
                    headers["Authorization"] = f"Bearer {token}"
                    r_srv = fetch_api_with_retry("wireguard/servers", headers=headers, max_retries=3, timeout=15)
            if r_srv is None:
                raise Exception("wireguard/servers request failed (None response)")
            r_srv.raise_for_status()
            servers = r_srv.json()
        except Exception as e:
            logger.error(f"Failed fetching servers: {e}")
            if "401" in str(e) and tg_token and tg_chat:
                global last_auth_alert_time
                now = time.time()
                if now - last_auth_alert_time > 43200:
                    last_auth_alert_time = now
                    send_telegram_alert(
                        tg_token,
                        tg_chat,
                        "⚠️ <b>e0f.cx: Истёк токен авторизации и автологин не удался!</b>\n\n"
                        "Синхронизация новых серверов остановлена, отдаётся кэш.\n"
                        "Пожалуйста, проверьте <code>EOF_EMAIL</code> и <code>EOF_PASSWORD</code> в .env."
                    )
            load_profile_cache_from_disk()
            return {"error": f"Failed fetching servers: {e}"}

        time.sleep(1.0)
        try:
            r_cfg = fetch_api_with_retry("wireguard/configs?scope=portal", headers=headers, max_retries=3, timeout=30)
            if r_cfg is not None and r_cfg.status_code == 401:
                logger.info("e0f.cx returned 401 on configs, attempting auto-login refresh...")
                new_token = auto_login_e0f()
                if new_token:
                    token = new_token
                    headers["Authorization"] = f"Bearer {token}"
                    time.sleep(1.0)
                    r_cfg = fetch_api_with_retry("wireguard/configs?scope=portal", headers=headers, max_retries=3, timeout=30)
            if r_cfg is None:
                raise Exception("wireguard/configs request failed (None response)")
            r_cfg.raise_for_status()
            configs = r_cfg.json()
        except Exception as e:
            logger.error(f"Failed fetching configs: {e}")
            load_profile_cache_from_disk()
            return {"error": f"Failed fetching configs: {e}"}

        # Filter active AWG servers (exclude plain WG and unavailable)
        awg_servers = [
            s for s in servers
            if not s.get('unavailable', False) and str(s['id']) not in ('105', '61')
        ]

        # 2. Active shared protocols (Mieru/Naive polling removed — obsolete)
        mieru_uris, mieru_servers, mieru_ok = [], [], False
        naive_uris, naive_servers, naive_ok = [], [], False
        time.sleep(1.0)
        tt_uris, tt_servers, tt_ok = fetch_trusttunnel_nodes(headers)
        time.sleep(1.0)
        hy2_uris, hy2_servers, hy2_ok = fetch_hysteria2_nodes(headers)

        # 3. Process each profile from profiles.json
        profiles = load_profiles()
        new_cache = {}
        all_warnings = []
        report_details = []

        for p_id, p_data in profiles.items():
            p_name = p_data["name"]
            p_sub = p_data["sub_token"]

            awg_uris, created_cnt, p_warns = sync_profile_awg(headers, p_name, awg_servers, configs, create_missing=True)
            if p_warns:
                all_warnings.extend([f"[{p_name}] {w}" for w in p_warns])

            relay_items = get_relay_protocol_links()
            transit_nodes = [item["uri"] for item in relay_items if item.get("uri")]
            if not transit_nodes:
                for k in ["SPB_RELAY_SS_URI", "SPB_RELAY_VLESS_URI", "SPB_TRANSIT_URI"]:
                    uri = (env_vars.get(k) or os.getenv(k) or "").strip()
                    if uri:
                        transit_nodes.append(uri)
            combined_uris = transit_nodes + awg_uris + tt_uris + hy2_uris
            sub_b64 = base64.b64encode("\n".join(combined_uris).encode('utf-8')).decode('ascii')

            p_cache_file = BASE_DIR / f"sub_cache_{p_name}.txt"
            try:
                p_cache_file.write_text(sub_b64, encoding="utf-8")
            except Exception:
                pass

            new_cache[p_sub] = {
                "b64": sub_b64,
                "name": p_name,
                "awg_count": len(awg_uris),
                "total_count": len(combined_uris)
            }

            report_details.append(
                f"👤 <b>{p_name}</b>: {len(awg_uris)} AWG + {len(tt_uris)} TT + {len(hy2_uris)} Hy2" + (f" + {len(transit_nodes)} Relay" if transit_nodes else "") + f" = <b>{len(combined_uris)} узлов</b>"
            )

        # Maintain backward compatible default cache
        default_sub = env_vars.get("SECRET_TOKEN", "default_secret")
        if default_sub in new_cache:
            try:
                (BASE_DIR / "awg_sub_cache_working.txt").write_text(new_cache[default_sub]["b64"], encoding="utf-8")
            except Exception:
                pass

        profile_cache = new_cache
        last_sync_time = time.time()

        # Check server diff for Telegram notification
        curr_map = {str(s['id']): s.get('name') for s in servers if not s.get('unavailable', False)}
        for s in naive_servers:
            nid = f"naive_{s.get('id', s.get('name'))}"
            curr_map[nid] = f"{s.get('name')} (Naive)"
        for s in tt_servers:
            tid = f"tt_{s.get('ip', s.get('name'))}"
            curr_map[tid] = f"{s.get('name')} (TrustTunnel)"
        for s in mieru_servers:
            mid = f"mieru_{s.get('ip', s.get('name'))}"
            curr_map[mid] = f"{s.get('name')} (Mieru)"
        for s in hy2_servers:
            hid = f"hy2_{s.get('name')}"
            curr_map[hid] = f"{s.get('name')} (Hysteria2)"
        prev_map = {}
        if STATE_FILE.exists():
            try:
                with open(STATE_FILE, "r", encoding="utf-8") as f:
                    prev_map = json.load(f)
            except Exception:
                pass

        # Ignore protocols whose API call failed so temporary glitches/429 never trigger false deletion alerts
        failed_proto_prefixes = []
        if not tt_ok:
            failed_proto_prefixes.append("tt_")
        if not hy2_ok:
            failed_proto_prefixes.append("hy2_")
        if not naive_ok:
            failed_proto_prefixes.append("naive_")
        if not mieru_ok:
            failed_proto_prefixes.append("mieru_")

        new_servers = [name for sid, name in curr_map.items() if sid not in prev_map]
        lost_servers = [
            name for sid, name in prev_map.items()
            if sid not in curr_map and not any(sid.startswith(pref) for pref in failed_proto_prefixes)
        ]

        if (new_servers or lost_servers or all_warnings) and tg_token and tg_chat:
            msg_lines = ["<b>⚡ e0f.cx: Обновление протоколов</b>\n"]
            if new_servers:
                msg_lines.append("<b>➕ Добавлены серверы:</b>")
                for n in new_servers:
                    msg_lines.append(f"  • {n}")
            if lost_servers:
                msg_lines.append("\n<b>➖ Удалены серверы:</b>")
                for n in lost_servers:
                    msg_lines.append(f"  • {n}")
            if all_warnings:
                msg_lines.append("\n<b>⚠️ Предупреждения по слотам:</b>")
                for w in all_warnings:
                    msg_lines.append(f"  • {w}")
            msg_lines.append("\n<b>Текущие подписки:</b>")
            msg_lines.extend(report_details)
            send_telegram_alert(tg_token, tg_chat, "\n".join(msg_lines))

        try:
            with open(STATE_FILE, "w", encoding="utf-8") as f:
                json.dump(curr_map, f, indent=2, ensure_ascii=False)
        except Exception:
            pass

        logger.info(f"Sync complete. Active profiles: {len(profiles)}.")
        return {
            "status": "ok",
            "profiles": [
                {"name": v["name"], "nodes": v["total_count"], "awg": v["awg_count"]}
                for v in new_cache.values()
            ],
            "warnings": all_warnings,
            "timestamp": int(last_sync_time)
        }


# =====================================================================
# Profile Management Functions (Called via Telegram Bot)
# =====================================================================
def add_new_profile_via_telegram(name: str) -> dict:
    """Creates a new profile, allocates AWG configs with profile tag, returns sub url"""
    clean_name = name.strip().replace(" ", "_")
    if not clean_name:
        return {"error": "Имя профиля не может быть пустым."}

    profiles = load_profiles()
    # Check if exists
    for p_id, p_info in profiles.items():
        if p_info["name"].lower() == clean_name.lower():
            return {"error": f"Профиль с именем «{p_info['name']}» уже существует."}

    # Generate unique subscription token
    sub_token = f"sub_{clean_name.lower()}_{secrets.token_hex(4)}"

    profiles[clean_name] = {
        "name": clean_name,
        "sub_token": sub_token,
        "created_at": int(time.time())
    }
    save_profiles(profiles)

    # Trigger sync to create configs on e0f and build cache
    sync_res = do_sync()
    warnings = sync_res.get("warnings", [])

    matched = [p for p in sync_res.get("profiles", []) if p["name"] == clean_name]
    nodes_count = matched[0]["nodes"] if matched else 0
    awg_count = matched[0]["awg"] if matched else 0

    return {
        "ok": True,
        "name": clean_name,
        "sub_token": sub_token,
        "awg_count": awg_count,
        "total_nodes": nodes_count,
        "warnings": warnings
    }


def delete_profile_via_telegram(name: str) -> dict:
    """Deletes profile and frees up AWG configs on e0f for that profile"""
    clean_name = name.strip()
    profiles = load_profiles()

    target_key = None
    for k, v in profiles.items():
        if v["name"].lower() == clean_name.lower():
            target_key = k
            break

    if not target_key:
        return {"error": f"Профиль «{clean_name}» не найден."}

    real_name = profiles[target_key]["name"]
    del profiles[target_key]
    save_profiles(profiles)

    # Delete configs belonging to this profile from e0f to free slots
    env_vars = load_env()
    token = env_vars.get("EOF_TOKEN") or env_vars.get("PROFILE_1_EOF_TOKEN")
    freed_count = 0

    if token:
        headers = {"Authorization": f"Bearer {token}"}
        try:
            time.sleep(1.0)
            r_cfg = fetch_api_with_retry("wireguard/configs?scope=portal", headers=headers, max_retries=3, timeout=30)
            if r_cfg.status_code == 200:
                for c in r_cfg.json():
                    if c.get('name') == real_name:
                        cid = c.get('id')
                        try:
                            requests.delete(f"{API_BASE}/wireguard/configs/{cid}", headers=headers, timeout=10)
                            freed_count += 1
                        except Exception:
                            pass
        except Exception as e:
            logger.error(f"Error cleaning configs for '{real_name}': {e}")

    # Remove cache file
    p_cache_file = BASE_DIR / f"sub_cache_{real_name}.txt"
    if p_cache_file.exists():
        try:
            p_cache_file.unlink()
        except Exception:
            pass

    do_sync()

    return {
        "ok": True,
        "name": real_name,
        "freed_slots": freed_count
    }


# =====================================================================
# Telegram Bot Worker (Long-polling + Profile Commands)
# =====================================================================

def execute_proxy_command(cmd: str, args: list, sender_user_id: str = "", chat_id: str = "") -> dict:
    """Executes a proxy checker or subscription command and returns a result dict."""
    cmd = cmd.lower()
    env_vars = load_env()
    owner_user_id = env_vars.get("TELEGRAM_OWNER_ID", "")
    if not owner_user_id and sender_user_id:
        save_env_var("TELEGRAM_OWNER_ID", sender_user_id)
        owner_user_id = sender_user_id
        logger.info(f"Auto-bound Telegram Owner user_id: {sender_user_id}")

    # 1. /start, /help
    if cmd in ("/start", "/help"):
        help_msg = (
            "🤖 <b>e0f Protocol Subscription Manager</b>\n\n"
            "<b>Управление профилями:</b>\n"
            "➕ <code>/newprofile &lt;имя&gt;</code> — Создать новый профиль (выделит свои AWG серверы и выдаст ссылку)\n"
            "➖ <code>/delprofile &lt;имя&gt;</code> — Удалить профиль и освободить слоты на e0f\n"
            "📋 <code>/profiles</code> — Список всех профилей и ссылки подписок\n\n"
            "<b>VPN-каскад и синхронизация:</b>\n"
            "🩺 <code>/vpn</code> — Живой статус SPB Relay, EU-выхода и Smart DNS\n"
            "📊 <code>/status</code> — Статус серверов и слотов\n"
            "🔄 <code>/sync</code> — Принудительно обновить серверы\n"
            "♻️ <code>/rotate_protocols</code> — Заменить AWG и обновить доп. протоколы (владелец)\n"
            "🔎 <code>/check_nodes</code> (<code>/check</code>) — Перепроверить EU-ноды (владелец)"
        )
        return {"handled": True, "text": help_msg}

    # 1.1 /vpn
    if cmd == "/vpn":
        st = get_vpn_stack_status(force=True)
        relay_icon = "✅" if st["relay"]["ok"] else "❌"
        eu_ok = st["eu_exit"]["ok"] and st["eu_exit"].get("country") != "RU"
        eu_icon = "✅" if eu_ok else "❌"
        tg_lat = st["probes"]["telegram"].get("latency_ms")
        gg_ok = "OK" if st["probes"]["google_oauth"]["ok"] else "ERR"
        lines = [
            "🩺 <b>Статус VPN-каскада</b>\n",
            f"{relay_icon} <b>SPB Relay:</b> {st['relay']['status']} (Docker xray: {st['docker_xray']['status']})",
            f"{eu_icon} <b>EU Exit:</b> {st['eu_exit'].get('country') or '?'} {st['eu_exit'].get('city') or ''}".strip(),
            f"   TG API: {tg_lat if tg_lat is not None else '—'} ms | Google TLS: {gg_ok} | auto-нод: {st['auto_nodes']['count']}",
            f"🎯 <b>Smart DNS кэш:</b> {st['smartdns']['cached_count']} узлов ({', '.join(st['smartdns']['regions']) or '—'})",
            f"📦 <b>Доп. протоколы:</b> AWG={st['extra_protocols']['awg']}, TT={st['extra_protocols']['tt']}, Hy2={st['extra_protocols']['hy2']}",
            "\n🌐 Дашборд: <code>/dashboard?token=&lt;SUB_TOKEN&gt;</code>",
        ]
        return {"handled": True, "text": "\n".join(lines)}

    # 1.2 /rotate_protocols (owner-only)
    if cmd == "/rotate_protocols":
        if owner_user_id and sender_user_id and sender_user_id != owner_user_id:
            return {"handled": True, "text": "⛔ Команда /rotate_protocols доступна только владельцу бота."}
        res = execute_vpn_action("rotate_protocols", trigger="telegram")
        prefix = "♻️ " if res.get("ok") else "⚠️ "
        return {"handled": True, "text": prefix + res.get("message", "")}

    # 1.3 /check_nodes (owner-only)
    if cmd == "/check_nodes":
        if owner_user_id and sender_user_id and sender_user_id != owner_user_id:
            return {"handled": True, "text": "⛔ Команда /check_nodes доступна только владельцу бота."}
        res = execute_vpn_action("check_nodes", trigger="telegram")
        prefix = "⏳ " if res.get("ok") else "⚠️ "
        return {"handled": True, "text": prefix + res.get("message", "")}

    # 2. /newprofile or /add or /create
    if cmd in ("/newprofile", "/add", "/create"):
        if not args:
            return {"handled": True, "text": "⚠️ Укажите имя профиля, например:\n<code>/newprofile Work</code>"}
        p_name = args[0]
        res = add_new_profile_via_telegram(p_name)
        if "error" in res:
            return {"handled": True, "text": f"❌ Ошибка: {res['error']}"}
        urls = get_sub_urls(res['sub_token'])
        lines = [
            f"✅ <b>Профиль «{res['name']}» успешно создан!</b>\n",
            "🔗 <b>Ссылки подписки:</b>",
            f"🔹 <b>Shadowrocket (Origin VPS):</b>\n<code>{urls['origin']}</code>",
            f"📡 <b>Роутер (Mihomo, без релеев):</b>\n<code>{urls['mihomo']}</code>",
            f"🔸 <b>Резервная (Cloudflare Edge):</b>\n<code>{urls['backup']}</code>\n",
            f"⚡ <b>AmneziaWG:</b> {res['awg_count']} серверов (с тегом [{res['name']}])",
            f"🛡 <b>Доп. протоколы:</b> {res['total_nodes'] - res['awg_count']} (TrustTunnel, Hysteria2, SPB Relay)",
            f"Всего в подписке: <b>{res['total_nodes']} узлов</b>"
        ]
        if res.get("warnings"):
            lines.append("\n⚠️ <b>Предупреждения по слотам:</b>")
            for w in res["warnings"]:
                lines.append(f"  • {w}")
        return {"handled": True, "text": "\n".join(lines)}

    # 3. /delprofile or /delete or /del
    if cmd in ("/delprofile", "/delete", "/del"):
        if not args:
            return {"handled": True, "text": "⚠️ Укажите имя профиля для удаления, например:\n<code>/delprofile Work</code>"}
        p_name = args[0]
        res = delete_profile_via_telegram(p_name)
        if "error" in res:
            return {"handled": True, "text": f"❌ Ошибка: {res['error']}"}
        return {
            "handled": True,
            "text": (
                f"🗑 <b>Профиль «{res['name']}» удалён!</b>\n"
                f"Освобождено слотов на e0f.cx: <b>{res['freed_slots']}</b>."
            )
        }

    # 4. /profiles or /list
    if cmd in ("/profiles", "/list"):
        profiles = load_profiles()
        lines = ["📋 <b>Активные профили подписок:</b>\n"]
        for k, p in profiles.items():
            p_name = p["name"]
            urls = get_sub_urls(p["sub_token"])
            info = profile_cache.get(p["sub_token"], {})
            total = info.get("total_count", 0)
            awg = info.get("awg_count", 0)
            lines.append(f"👤 <b>Профиль: {p_name}</b> ({total} узлов, AWG: {awg})")
            lines.append(f"🔹 <b>Shadowrocket (Origin):</b>\n<code>{urls['origin']}</code>")
            lines.append(f"📡 <b>Роутер (Mihomo, без релеев):</b>\n<code>{urls['mihomo']}</code>")
            lines.append(f"🔸 <b>Резервная (Cloudflare):</b>\n<code>{urls['backup']}</code>\n")
        return {"handled": True, "text": "\n".join(lines)}

    # 5. /status
    if cmd == "/status":
        lines = ["📊 <b>Статус EU Node Checker</b>\n"]
        checker_state = {}
        if CHECKER_STATE_FILE.exists():
            try:
                with open(CHECKER_STATE_FILE, "r", encoding="utf-8") as csf:
                    checker_state = json.load(csf)
            except Exception:
                pass
        active_nodes = checker_state.get("nodes") or checker_state.get("web", [])
        last_check_str = checker_state.get("updated_at") or checker_state.get("last_check", "")
        if active_nodes:
            lines.append(f"✅ <b>Быстрые EU-ноды: {len(active_nodes)}</b>")
            for node in active_nodes[:10]:
                lines.append(f"  • {node}")
            if len(active_nodes) > 10:
                lines.append(f"  ... и ещё {len(active_nodes) - 10}")
        else:
            lines.append("❌ <b>Нет активных EU-нод</b>")
        if last_check_str:
            lines.append(f"\n⏱ Последняя проверка: {last_check_str}")
        import datetime as _dt
        now_utc = _dt.datetime.utcnow()
        hour = now_utc.hour
        next_h = ((hour // 3) + 1) * 3
        if next_h >= 24:
            next_check = now_utc.replace(hour=0, minute=0, second=0, microsecond=0) + _dt.timedelta(days=1)
        else:
            next_check = now_utc.replace(hour=next_h, minute=0, second=0, microsecond=0)
        delta = next_check - now_utc
        mins_left = int(delta.total_seconds() // 60)
        h_left, m_left = divmod(mins_left, 60)
        eta_str = f"{h_left}ч {m_left}мин" if h_left > 0 else f"{m_left}мин"
        lines.append(f"🕐 Следующая проверка: через {eta_str}")

        if not profile_cache:
            load_profile_cache_from_disk()
        profiles = load_profiles()
        lines.append("\n📦 <b>Подписки:</b>")
        for k, p in profiles.items():
            p_name = p["name"]
            info = profile_cache.get(p["sub_token"], {})
            total = info.get("total_count", 0)
            awg = info.get("awg_count", 0)
            lines.append(f"  👤 {p_name}: {total} серверов (AWG: {awg})")
        if last_sync_time:
            lines.append(f"\n⏱ Последняя синхронизация e0f: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last_sync_time))}")
        return {"handled": True, "text": "\n".join(lines)}

    # 6. /check
    if cmd == "/check":
        if owner_user_id and sender_user_id and sender_user_id != owner_user_id:
            return {"handled": True, "text": "⛔ Команда /check доступна только владельцу бота."}
        import subprocess
        run_script = BASE_DIR / "run.sh"
        if run_script.exists():
            subprocess.Popen(["bash", str(run_script)], cwd=str(BASE_DIR))
            return {
                "handled": True,
                "text": "⏳ Запущена полная проверка прокси-серверов (Web + API).\nЭто займёт около 15-20 минут. Отчёт придёт автоматически по завершении!"
            }
        else:
            return {"handled": True, "text": "⚠️ Скрипт run.sh не найден на сервере."}

    # 7. /sync
    if cmd == "/sync":
        res = do_sync()
        summary = ", ".join([f"{p['name']}: {p['nodes']}" for p in res.get('profiles', [])])
        return {"handled": True, "text": f"✅ Синхронизация завершена!\n{summary}"}

    return {"handled": False, "error": f"Unknown command: {cmd}"}


def telegram_bot_worker():
    logger.info("Telegram Bot worker started.")
    offset = 0

    session = requests.Session()
    try:
        env_vars = load_env()
        tg_tok = env_vars.get("TELEGRAM_BOT_TOKEN")
        proxies = get_telegram_proxies()
        session.proxies = proxies or {}
        if tg_tok:
            session.post(f"https://api.telegram.org/bot{tg_tok}/deleteWebhook", timeout=10)
    except Exception:
        pass

    while True:
        try:
            env_vars = load_env()
            tg_token = env_vars.get("TELEGRAM_BOT_TOKEN")
            current_chat_id = env_vars.get("TELEGRAM_CHAT_ID")
            proxies = get_telegram_proxies()
            session.proxies = proxies or {}

            if not tg_token:
                time.sleep(10)
                continue

            # timeout=2 keeps polling alive without triggering proxy idle socket disconnects
            url = f"https://api.telegram.org/bot{tg_token}/getUpdates?offset={offset}&timeout=0"
            r = session.get(url, timeout=10)
            if r.status_code == 409:
                logger.warning("Telegram 409 Conflict (webhook active or another client). Deleting webhook...")
                try:
                    session.post(f"https://api.telegram.org/bot{tg_token}/deleteWebhook", timeout=10)
                except Exception:
                    pass
                time.sleep(3)
                continue

            if r.status_code == 200:
                data = r.json()
                for update in data.get("result", []):
                    offset = update["update_id"] + 1

                    msg = update.get("message")
                    if not msg:
                        continue

                    chat_id = str(msg["chat"]["id"])
                    raw_text = msg.get("text", "").strip()

                    # Auto-bind chat ID and owner user_id
                    sender_user_id = str(msg.get("from", {}).get("id", ""))
                    if not chat_id.startswith("-"):
                        if not current_chat_id or current_chat_id != chat_id:
                            save_env_var("TELEGRAM_CHAT_ID", chat_id)
                            current_chat_id = chat_id
                            logger.info(f"Auto-bound Telegram Chat ID: {chat_id}")

                    parts = raw_text.split()
                    raw_cmd = parts[0].lower() if parts else ""
                    # Strip @botusername suffix (e.g. /start@podpisici_bot -> /start)
                    cmd = raw_cmd.split("@")[0]
                    args = parts[1:] if len(parts) > 1 else []

                    res = execute_proxy_command(cmd, args, sender_user_id, chat_id)
                    if res.get("text"):
                        send_telegram_alert(tg_token, chat_id, res["text"])

            time.sleep(1)

        except Exception as e:
            logger.warning(f"Telegram polling error: {e}")
            time.sleep(5)


# =====================================================================
# Web Status Page Builder
# =====================================================================
def build_status_page() -> str:
    """Builds a public HTML status page with Gemini node health and subscription info."""
    import datetime as _dt
    checker_state = {}
    if CHECKER_STATE_FILE.exists():
        try:
            with open(CHECKER_STATE_FILE, "r", encoding="utf-8") as f:
                checker_state = json.load(f)
        except Exception:
            pass

    gemini_web = checker_state.get("web", [])
    gemini_api = checker_state.get("api", [])
    last_check = checker_state.get("last_check", "Нет данных")
    history = checker_state.get("history", [])

    # Profiles count (no tokens exposed)
    profiles = load_profiles()
    profile_info = []
    for p_id, p in profiles.items():
        info = profile_cache.get(p["sub_token"], {})
        profile_info.append({
            "name": p["name"],
            "total": info.get("total_count", 0),
            "awg": info.get("awg_count", 0)
        })

    # Next cron
    now_utc = _dt.datetime.utcnow()
    hour = now_utc.hour
    next_h = ((hour // 3) + 1) * 3
    if next_h >= 24:
        next_check_dt = now_utc.replace(hour=0, minute=0, second=0, microsecond=0) + _dt.timedelta(days=1)
    else:
        next_check_dt = now_utc.replace(hour=next_h, minute=0, second=0, microsecond=0)
    delta = next_check_dt - now_utc
    mins_left = int(delta.total_seconds() // 60)
    h_left, m_left = divmod(mins_left, 60)
    next_check_str = f"{next_h:02d}:00 UTC (через {h_left}ч {m_left}мин)" if h_left > 0 else f"{next_h:02d}:00 UTC (через {m_left}мин)"

    # Build node rows
    all_nodes = sorted(set(gemini_web + gemini_api))
    node_rows = ""
    for node in all_nodes:
        web_ok = node in gemini_web
        api_ok = node in gemini_api
        web_dot = '<span class="dot green" title="Web OK">●</span>' if web_ok else '<span class="dot red" title="Web FAIL">●</span>'
        api_dot = '<span class="dot green" title="API OK">●</span>' if api_ok else '<span class="dot red" title="API FAIL">●</span>'
        node_rows += f'<tr><td class="node-name">{node}</td><td>{web_dot} Web</td><td>{api_dot} API</td></tr>\n'

    if not node_rows:
        node_rows = '<tr><td colspan="3" style="text-align:center;color:#888">Нет данных о нодах</td></tr>'

    # Profile rows
    prof_rows = ""
    for p in profile_info:
        prof_rows += f'<tr><td>👤 {p["name"]}</td><td>{p["total"]} серверов</td><td>AWG: {p["awg"]}</td></tr>\n'

    # History table (last 5)
    hist_rows = ""
    for entry in history[:5]:
        ts = entry.get("ts", "")
        w = len(entry.get("web", []))
        a = len(entry.get("api", []))
        hist_rows += f'<tr><td>{ts}</td><td>{w}</td><td>{a}</td></tr>\n'

    html = f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta http-equiv="refresh" content="60">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gemini Proxy Checker — Статус</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: #0d1117; color: #c9d1d9; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; padding: 20px; }}
  h1 {{ color: #58a6ff; font-size: 1.5em; margin-bottom: 8px; }}
  h2 {{ color: #8b949e; font-size: 1em; margin: 20px 0 8px; text-transform: uppercase; letter-spacing: 1px; }}
  .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; margin-bottom: 16px; }}
  .meta {{ color: #8b949e; font-size: 0.85em; margin-bottom: 16px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9em; }}
  th {{ color: #8b949e; text-align: left; padding: 6px 10px; border-bottom: 1px solid #30363d; font-weight: normal; }}
  td {{ padding: 6px 10px; border-bottom: 1px solid #21262d; }}
  tr:last-child td {{ border-bottom: none; }}
  .node-name {{ font-family: monospace; }}
  .dot {{ font-size: 1.2em; }}
  .dot.green {{ color: #3fb950; }}
  .dot.red {{ color: #f85149; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 0.75em; font-weight: bold; }}
  .badge.ok {{ background: #1a4731; color: #3fb950; }}
  .badge.warn {{ background: #3d2f00; color: #e3b341; }}
  .footer {{ color: #484f58; font-size: 0.75em; margin-top: 20px; text-align: center; }}
  .summary {{ display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 16px; }}
  .stat {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 12px 20px; text-align: center; }}
  .stat .num {{ font-size: 2em; font-weight: bold; color: #3fb950; }}
  .stat .label {{ font-size: 0.8em; color: #8b949e; margin-top: 4px; }}
</style>
</head>
<body>
<h1>🤖 Gemini Proxy Checker</h1>
<p class="meta">Последняя проверка: <b>{last_check}</b> &nbsp;|&nbsp; Следующая: <b>{next_check_str}</b> &nbsp;|&nbsp; <span style="color:#484f58">Обновляется каждые 60 сек</span></p>

<div class="summary">
  <div class="stat"><div class="num">{len(gemini_web)}</div><div class="label">Web ноды</div></div>
  <div class="stat"><div class="num">{len(gemini_api)}</div><div class="label">API ноды</div></div>
  <div class="stat"><div class="num">{sum(p["total"] for p in profile_info)}</div><div class="label">Серверов в подписках</div></div>
</div>

<div class="card">
<h2>Gemini Ноды</h2>
<table>
<tr><th>Нода</th><th>Web</th><th>API</th></tr>
{node_rows}
</table>
</div>

<div class="card">
<h2>Подписки</h2>
<table>
<tr><th>Профиль</th><th>Серверов</th><th>AWG</th></tr>
{prof_rows}
</table>
</div>

{'<div class="card"><h2>История проверок</h2><table><tr><th>Время</th><th>Web нод</th><th>API нод</th></tr>' + hist_rows + '</table></div>' if hist_rows else ''}

<p class="footer">gemini-proxy-checker &nbsp;•&nbsp; {now_utc.strftime('%Y-%m-%d %H:%M:%S')} UTC</p>
</body>
</html>"""
    return html


# =====================================================================
# HTTP Request Handler
# =====================================================================
class SubscriptionHandler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.do_GET()

    def log_message(self, format, *args):
        logger.info(f"{self.client_address[0]} - {args[0]} {args[1]}")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        req_token = qs.get("token", [""])[0]

        # 1. Health check
        if path == "/health":
            resp_bytes = json.dumps({"status": "healthy", "service": "e0f-telegram-sub"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp_bytes)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(resp_bytes)
            return

        # 2. Trigger sync
        if path in ("/trigger", "/sync"):
            profiles = load_profiles()
            valid_tokens = [p["sub_token"] for p in profiles.values()]
            if req_token not in valid_tokens:
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"403 Forbidden")
                return
            result = do_sync()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(json.dumps(result, indent=2, ensure_ascii=False).encode('utf-8'))
            return

        # 3. Subscription endpoint: /sub, /awg, /
        if path in ("/sub", "/awg", "/"):
            global profile_cache
            if not profile_cache or req_token not in profile_cache:
                do_sync()

            matched_profile = profile_cache.get(req_token)
            if not matched_profile:
                self.send_response(403)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"403 Forbidden: Invalid subscription token.\n")
                return

            sub_b64 = matched_profile["b64"]
            sub_bytes = sub_b64.encode('ascii')
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(sub_bytes)))
            self.send_header("Connection", "close")
            self.send_header("Subscription-Userinfo", f"upload=0; download=0; total=1073741824000; expire=2148091000")
            self.send_header("Profile-Update-Interval", "1")
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
            self.send_header("Pragma", "no-cache")
            self.send_header("Expires", "0")
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(sub_bytes)
            return

        # 3.05 Native Mihomo (Clash Meta) YAML subscription endpoint: /mihomo, /clash
        # Default for home router: excludes SPB Relays (&relays=0), includes AWG (&awg=1) and TrustTunnel H2+H3 (&tt_h3=1)
        if path in ("/mihomo", "/clash"):
            if not profile_cache or req_token not in profile_cache:
                do_sync()

            matched_profile = profile_cache.get(req_token)
            if not matched_profile:
                self.send_response(403)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
                self.end_headers()
                self.wfile.write(b"403 Forbidden: Invalid subscription token.\n")
                return

            include_relays = qs.get("relays", ["0"])[0].lower() in ("1", "true", "yes")
            include_awg = qs.get("awg", ["1"])[0].lower() in ("1", "true", "yes")
            include_tt_h3 = qs.get("tt_h3", ["1"])[0].lower() in ("1", "true", "yes")

            exclude_hosts = []
            if not include_relays:
                env_vars = load_env()
                relay_host = (env_vars.get("RELAY_PUBLIC_HOST") or "").strip()
                if relay_host:
                    exclude_hosts.append(relay_host)
                origin_url = (env_vars.get("ORIGIN_SUB_URL") or "").strip()
                if origin_url:
                    parsed_origin = urllib.parse.urlparse(origin_url)
                    if parsed_origin.hostname:
                        exclude_hosts.append(parsed_origin.hostname)

            from mihomo_builder import build_mihomo_yaml_from_sub_b64
            yaml_text = build_mihomo_yaml_from_sub_b64(
                matched_profile["b64"],
                include_awg=include_awg,
                include_tt_h3=include_tt_h3,
                include_relays=include_relays,
                exclude_hosts=exclude_hosts,
            )
            payload = yaml_text.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/yaml; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.send_header("Profile-Update-Interval", "1")
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
            self.send_header("Pragma", "no-cache")
            self.send_header("Expires", "0")
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(payload)
            return

        # 3.1 Shadowrocket conf endpoint
        if path in ("/conf", "/shadowrocket.conf"):
            conf_path = Path(__file__).resolve().parent / "shadowrocket.conf"
            if conf_path.exists():
                conf_bytes = conf_path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(conf_bytes)))
                self.send_header("Connection", "close")
                self.send_header("Profile-Update-Interval", "1")
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(conf_bytes)
                return

        # 3.2 Token-gated personalized Smart DNS configs (/smartdns-conf, /doheof.conf)
        if path in ("/smartdns-conf", "/doheof.conf"):
            profiles = load_profiles()
            valid_tokens = [p.get("sub_token") for p in profiles.values() if isinstance(p, dict) and p.get("sub_token")]
            if not req_token or req_token not in valid_tokens:
                body = b"403 Forbidden: Invalid subscription token.\n"
                self.send_response(403)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(body)
                return

            region = qs.get("region", ["Russia"])[0]
            proto = qs.get("proto", ["doh"])[0]
            server_endpoint = resolve_smartdns_endpoint(region=region, proto=proto)
            if not server_endpoint:
                body = b"503 Service Unavailable: Unable to resolve e0f.cx Smart DNS server.\n"
                self.send_response(503)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(body)
                return

            if path == "/doheof.conf":
                rendered = build_smartdns_host_file(server_endpoint)
            else:
                self_url = build_self_update_url(self.headers, path, parsed.query)
                rendered = build_merged_smartdns_conf(server_endpoint, self_url)

            if rendered is None:
                body = b"500 Internal Server Error: Template or base config missing.\n"
                self.send_response(500)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(body)
                return

            payload = rendered.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.send_header("Profile-Update-Interval", "1")
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
            self.send_header("Pragma", "no-cache")
            self.send_header("Expires", "0")
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(payload)
            return

        # 4. Web status page & 5. Unified VPN Dashboard (all auth-gated + brute-force protected)
        if path in ("/status", "/dashboard", "/api/dashboard-status"):
            client_ip = _get_real_client_ip(self.headers, self.client_address)
            if _is_ip_rate_limited(client_ip):
                body = b"429 Too Many Requests\n"
                self.send_response(429)
                self.send_header("Retry-After", "600")
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(body)
                return

            auth_ok = check_dashboard_auth(self.headers, req_token)
            _record_auth_result(client_ip, auth_ok)
            if not auth_ok:
                body = b"401 Unauthorized\n"
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="VPN Dashboard"')
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(body)
                return

            if path == "/status":
                payload = build_status_page().encode("utf-8")
                ctype = "text/html; charset=utf-8"
            elif path == "/dashboard":
                payload = build_dashboard_html().encode("utf-8")
                ctype = "text/html; charset=utf-8"
            else:
                force_flag = qs.get("force", ["0"])[0] in ("1", "true", "yes")
                payload = json.dumps(get_vpn_stack_status(force=force_flag), ensure_ascii=False).encode("utf-8")
                ctype = "application/json; charset=utf-8"

            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
            self.send_header("Pragma", "no-cache")
            self.send_header("Expires", "0")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(payload)
            return


        self.send_response(404)
        self.end_headers()
        self.wfile.write(b"Not Found")



    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/api/action":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                raw_body = self.rfile.read(content_length).decode("utf-8") if content_length > 0 else "{}"
                data = json.loads(raw_body or "{}")
            except Exception:
                data = {}
            req_token = qs.get("token", [""])[0] or str(data.get("token") or "")
            if not check_dashboard_auth(self.headers, req_token):
                payload = json.dumps({"ok": False, "message": "Unauthorized"}).encode("utf-8")
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="VPN Dashboard"')
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
                return

            action = str(data.get("action") or "")
            result = execute_vpn_action(action, trigger="web")
            status_code = 200 if result.get("ok") else (409 if result.get("busy") else 400)
            payload = json.dumps(result, ensure_ascii=False).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            return

        if parsed.path == "/api/tg_command":
            client_ip = self.client_address[0]
            forwarded = self.headers.get("X-Forwarded-For") or self.headers.get("X-Real-IP") or ""
            is_local = (client_ip in ("127.0.0.1", "::1", "localhost")) and not forwarded
            if not is_local and not check_dashboard_auth(self.headers, ""):
                self.send_response(401)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("WWW-Authenticate", 'Basic realm="VPN Dashboard"')
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
                self.end_headers()
                self.wfile.write(json.dumps({"error": "Unauthorized"}).encode("utf-8"))
                return

            try:
                content_length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(content_length).decode("utf-8")
                data = json.loads(body)
                cmd = data.get("cmd", "")
                args = data.get("args", [])
                sender_user_id = str(data.get("sender_user_id", ""))
                chat_id = str(data.get("chat_id", ""))

                result = execute_proxy_command(cmd, args, sender_user_id, chat_id)
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
                self.end_headers()
                self.wfile.write(json.dumps(result, ensure_ascii=False).encode("utf-8"))
            except Exception as e:
                logger.exception(f"Error handling /api/tg_command: {e}")
                self.send_response(500)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))
            return

        self.send_response(404)
        self.end_headers()
        self.wfile.write(b"Not Found")

def background_scheduler(interval_seconds: int = 1800):
    logger.info(f"Background sync worker started (interval: {interval_seconds}s).")
    while True:
        try:
            do_sync()
        except Exception as e:
            logger.error(f"Error in background sync: {e}")
        time.sleep(interval_seconds)


def run_server(port: int = 8088):
    env_vars = load_env()
    bot_token = env_vars.get("TELEGRAM_BOT_TOKEN") or ""
    save_env_var("TELEGRAM_BOT_TOKEN", bot_token)

    # Load cached profiles from disk first so service is ready immediately
    load_profile_cache_from_disk()
    load_shared_proto_cache_from_disk()

    # Initial sync & Smart DNS cache warm-up
    do_sync()
    try:
        fetch_e0f_smartdns_servers()
    except Exception as exc:
        logger.warning(f"Initial Smart DNS cache warm-up skipped: {exc}")

    # Start background scheduler
    t_sync = threading.Thread(target=background_scheduler, args=(1800,), daemon=True)
    t_sync.start()

    # Start VPN cascade watchdog (5-min interval, 30-min alert cooldown)
    t_watchdog = threading.Thread(target=vpn_watchdog_worker, args=(300,), daemon=True)
    t_watchdog.start()

    # Start Telegram Bot worker (enabled by default if bot token present, or via ENABLE_SUB_TG_BOT)
    enable_tg = env_vars.get("ENABLE_SUB_TG_BOT", "true").lower() in ("true", "1", "yes")
    if enable_tg and bot_token:
        t_tg = threading.Thread(target=telegram_bot_worker, daemon=True)
        t_tg.start()

    server_address = ('127.0.0.1', port)
    httpd = ThreadingHTTPServer(server_address, SubscriptionHandler)
    logger.info("=" * 60)
    logger.info(f"e0f Telegram Subscription Service running on port {port}")
    profiles = load_profiles()
    for p_id, p in profiles.items():
        logger.info(f"Profile '{p['name']}': http://<VPS_IP>:{port}/sub?token={p['sub_token']}")
    logger.info("=" * 60)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down...")
        httpd.server_close()


if __name__ == "__main__":
    port = int(os.getenv("PORT", 8088))
    run_server(port)
