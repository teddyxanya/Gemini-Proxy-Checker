#!/usr/bin/env python3
"""
Mihomo (Clash Meta >= v1.19.21) YAML proxy-provider builder for e0f_sub_server.py.

Generates a native Mihomo `proxies:` YAML document combining:
  1. All 8 SPB Relay protocols from /usr/local/etc/xray/config.json & /etc/hysteria/config.yaml:
     - 8443 VLESS + Reality (TCP, xtls-rprx-vision)
     - 8444 VLESS + Reality RU SNI (TCP, xtls-rprx-vision)
     - 8445 VLESS + XHTTP + Reality (RU SNI)
     - 443  VLESS + WS + TLS (via Traefik/Nginx -> 127.0.0.1:8446)
     - 8447 VLESS + gRPC + Reality (RU SNI)
     - 443  Trojan + WS + TLS (via Traefik/Nginx -> 127.0.0.1:8448)
     - 8388 Shadowsocks (2022-blake3-aes-128-gcm)
     - 8449 Hysteria2 + Salamander (RU SNI)
  2. e0f.cx Hysteria2 nodes (from hysteria2:// URIs)
  3. e0f.cx TrustTunnel nodes (from tt:// TLV URIs or raw API JSON) — HTTP/2 (TCP) + optional HTTP/3 (QUIC)
  4. Optional e0f.cx AmneziaWG nodes (from wg:// URIs with obfsParam) -> `type: wireguard` + `amnezia-wg-option`

Zero third-party dependencies (Python 3.10+ stdlib only).

Integration into `e0f_sub_server.py` (inside `SubscriptionHandler.do_GET`):

    if path in ("/mihomo", "/clash"):
        if not profile_cache or req_token not in profile_cache:
            do_sync()
        matched_profile = profile_cache.get(req_token)
        if not matched_profile:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"403 Forbidden: Invalid subscription token.\n")
            return
        include_awg = qs.get("awg", ["0"])[0] in ("1", "true", "yes")
        include_tt_h3 = qs.get("tt_h3", ["1"])[0] in ("1", "true", "yes")
        from mihomo_builder import build_mihomo_yaml_from_sub_b64
        yaml_text = build_mihomo_yaml_from_sub_b64(
            matched_profile["b64"],
            include_awg=include_awg,
            include_tt_h3=include_tt_h3,
        )
        payload = yaml_text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/yaml; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Profile-Update-Interval", "1")
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)
        return
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple


# =====================================================================
# TrustTunnel TLV Decoder (decodes Shadowrocket tt://?<b64> URIs)
# =====================================================================
def _read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise ValueError("Truncated varint in tt:// TLV payload")


def parse_tt_uri(uri: str) -> Optional[Dict[str, Any]]:
    """Decode a Shadowrocket `tt://?<urlsafe-b64>` TLV URI into raw fields."""
    if not uri.startswith("tt://"):
        return None
    raw_q = uri.split("?", 1)[1] if "?" in uri else uri[5:]
    raw_q = raw_q.split("#", 1)[0].strip()
    if not raw_q:
        return None
    padded = raw_q + "=" * (-len(raw_q) % 4)
    try:
        data = base64.urlsafe_b64decode(padded)
    except Exception:
        return None

    pos = 0
    out: Dict[str, Any] = {"addresses": []}
    while pos < len(data):
        tag, pos = _read_varint(data, pos)
        length, pos = _read_varint(data, pos)
        chunk = data[pos : pos + length]
        pos += length
        if tag == 0:
            v, _ = _read_varint(chunk, 0)
            out["version"] = v
        elif tag == 1:
            out["hostname"] = chunk.decode("utf-8", errors="replace")
        elif tag == 2:
            out["addresses"].append(chunk.decode("utf-8", errors="replace"))
        elif tag == 3:
            out["sni"] = chunk.decode("utf-8", errors="replace")
        elif tag == 5:
            out["username"] = chunk.decode("utf-8", errors="replace")
        elif tag == 6:
            out["password"] = chunk.decode("utf-8", errors="replace")
        elif tag == 12:
            out["name"] = chunk.decode("utf-8", errors="replace")

    if not out.get("username") or not out.get("password"):
        return None
    return out


# =====================================================================
# Individual Protocol -> Mihomo Proxy Dict Converters
# =====================================================================
def vless_uri_to_mihomo(uri: str) -> Optional[Dict[str, Any]]:
    """Convert a vless:// URI (TCP/XHTTP/gRPC/WS + Reality/TLS) to Mihomo dict."""
    u = urllib.parse.urlparse(uri)
    if u.scheme.lower() != "vless" or not u.hostname or not u.username:
        return None
    qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    name = urllib.parse.unquote(u.fragment) or f"VLESS-{u.hostname}"
    port = u.port or 443
    net = qs.get("type", "tcp").lower()
    sec = qs.get("security", "none").lower()

    node: Dict[str, Any] = {
        "name": name,
        "type": "vless",
        "server": u.hostname,
        "port": port,
        "uuid": urllib.parse.unquote(u.username),
        "udp": True,
    }
    if qs.get("flow"):
        node["flow"] = qs["flow"]

    if sec in ("tls", "reality"):
        node["tls"] = True
        if qs.get("sni"):
            node["servername"] = qs["sni"]
        if qs.get("fp"):
            node["client-fingerprint"] = qs["fp"]
        if qs.get("insecure") in ("1", "true"):
            node["skip-cert-verify"] = True

    if sec == "reality":
        ropts: Dict[str, Any] = {}
        if qs.get("pbk"):
            ropts["public-key"] = qs["pbk"]
        if qs.get("sid"):
            ropts["short-id"] = qs["sid"]
        if ropts:
            node["reality-opts"] = ropts

    if net == "xhttp":
        node["network"] = "xhttp"
        xopts: Dict[str, Any] = {"path": qs.get("path", "/"), "mode": qs.get("mode", "auto")}
        if qs.get("host"):
            xopts["host"] = qs["host"]
        node["xhttp-opts"] = xopts
    elif net == "ws":
        node["network"] = "ws"
        wopts: Dict[str, Any] = {"path": qs.get("path", "/")}
        if qs.get("host"):
            wopts["headers"] = {"Host": qs["host"]}
        node["ws-opts"] = wopts
    elif net == "grpc":
        node["network"] = "grpc"
        node["grpc-opts"] = {"grpc-service-name": qs.get("serviceName", "")}
    else:
        node["network"] = "tcp"

    return node


def trojan_uri_to_mihomo(uri: str) -> Optional[Dict[str, Any]]:
    """Convert a trojan:// URI (TCP/WS/gRPC + TLS) to Mihomo dict."""
    u = urllib.parse.urlparse(uri)
    if u.scheme.lower() != "trojan" or not u.hostname or not u.username:
        return None
    qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    name = urllib.parse.unquote(u.fragment) or f"Trojan-{u.hostname}"
    net = qs.get("type", "tcp").lower()

    node: Dict[str, Any] = {
        "name": name,
        "type": "trojan",
        "server": u.hostname,
        "port": u.port or 443,
        "password": urllib.parse.unquote(u.username),
        "udp": True,
    }
    if qs.get("sni"):
        node["sni"] = qs["sni"]
    if qs.get("fp"):
        node["client-fingerprint"] = qs["fp"]
    if qs.get("insecure") in ("1", "true"):
        node["skip-cert-verify"] = True

    if net == "ws":
        node["network"] = "ws"
        wopts: Dict[str, Any] = {"path": qs.get("path", "/")}
        if qs.get("host"):
            wopts["headers"] = {"Host": qs["host"]}
        node["ws-opts"] = wopts
    elif net == "grpc":
        node["network"] = "grpc"
        node["grpc-opts"] = {"grpc-service-name": qs.get("serviceName", "")}

    return node


def ss_uri_to_mihomo(uri: str) -> Optional[Dict[str, Any]]:
    """Convert an ss:// URI (SIP002 base64 userinfo) to Mihomo dict."""
    u = urllib.parse.urlparse(uri)
    if u.scheme.lower() != "ss" or not u.hostname or not u.username:
        return None
    raw_user = urllib.parse.unquote(u.username)
    if ":" in raw_user:
        cipher, password = raw_user.split(":", 1)
    else:
        padded = raw_user + "=" * (-len(raw_user) % 4)
        decoded = base64.urlsafe_b64decode(padded).decode("utf-8", errors="replace")
        if ":" not in decoded:
            return None
        cipher, password = decoded.split(":", 1)

    return {
        "name": urllib.parse.unquote(u.fragment) or f"SS-{u.hostname}",
        "type": "ss",
        "server": u.hostname,
        "port": u.port or 8388,
        "cipher": cipher,
        "password": password,
        "udp": True,
    }


def hysteria2_uri_to_mihomo(uri: str) -> Optional[Dict[str, Any]]:
    """Convert a hysteria2:// or hy2:// URI to Mihomo dict."""
    u = urllib.parse.urlparse(uri)
    if u.scheme.lower() not in ("hysteria2", "hy2") or not u.hostname:
        return None
    qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    name = urllib.parse.unquote(u.fragment) or f"Hy2-{u.hostname}"

    node: Dict[str, Any] = {
        "name": name,
        "type": "hysteria2",
        "server": u.hostname,
        "port": u.port or 443,
        "password": urllib.parse.unquote(u.username or ""),
        "alpn": ["h3"],
    }
    if qs.get("sni"):
        node["sni"] = qs["sni"]
    if qs.get("insecure") in ("1", "true"):
        node["skip-cert-verify"] = True
    if qs.get("obfs"):
        node["obfs"] = qs["obfs"]
    if qs.get("obfs-password"):
        node["obfs-password"] = qs["obfs-password"]
    if qs.get("mport"):
        node["ports"] = qs["mport"]
    return node


def trusttunnel_to_mihomo(
    server: str,
    port: int,
    username: str,
    password: str,
    name: str,
    sni: str = "",
    include_h3: bool = True,
) -> List[Dict[str, Any]]:
    """Build Mihomo `type: trusttunnel` proxy dict(s): HTTP/2 (TCP) + optional HTTP/3 (QUIC)."""
    base: Dict[str, Any] = {
        "name": f"{name} H2" if include_h3 else name,
        "type": "trusttunnel",
        "server": server,
        "port": int(port),
        "username": username,
        "password": password,
        "udp": True,
    }
    if sni:
        base["sni"] = sni

    nodes = [base]
    if include_h3:
        h3 = dict(base)
        h3["name"] = f"{name} H3"
        h3["quic"] = True
        h3["congestion-controller"] = "bbr"
        h3["bbr-profile"] = "standard"
        nodes.append(h3)
    return nodes


def tt_uri_to_mihomo(uri: str, include_h3: bool = True) -> List[Dict[str, Any]]:
    """Convert a Shadowrocket tt://?<b64> URI to Mihomo trusttunnel node(s)."""
    parsed = parse_tt_uri(uri)
    if not parsed:
        return []
    server = parsed.get("hostname", "")
    port = 443
    addrs = parsed.get("addresses") or []
    if addrs:
        ep = addrs[0]
        if ":" in ep:
            host_part, port_part = ep.rsplit(":", 1)
            server = host_part.strip("[]") or server
            try:
                port = int(port_part)
            except ValueError:
                port = 443
    if not server:
        return []
    return trusttunnel_to_mihomo(
        server=server,
        port=port,
        username=parsed["username"],
        password=parsed["password"],
        name=parsed.get("name") or f"TrustTunnel-{server}",
        sni=parsed.get("sni", ""),
        include_h3=include_h3,
    )


def _coerce_awg_val(key: str, val: Any) -> Any:
    s = str(val).strip()
    if key in ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4"):
        try:
            return int(s)
        except ValueError:
            return s
    if key in ("h1", "h2", "h3", "h4"):
        if re.fullmatch(r"\d+", s):
            return int(s)
        return s
    if s.lower() in ("true", "false"):
        return s.lower() == "true"
    return s


def wg_uri_to_mihomo(uri: str) -> Optional[Dict[str, Any]]:
    """Convert a Shadowrocket wg://...?obfs=amneziawg URI to Mihomo wireguard + amnezia-wg-option."""
    u = urllib.parse.urlparse(uri)
    if u.scheme.lower() != "wg" or not u.hostname:
        return None
    qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    name = urllib.parse.unquote(u.fragment) or f"AWG-{u.hostname}"

    node: Dict[str, Any] = {
        "name": name,
        "type": "wireguard",
        "server": u.hostname,
        "port": u.port or 51820,
        "ip": qs.get("ip", "10.0.0.2").split(",")[0].split("/")[0],
        "private-key": qs.get("privateKey", ""),
        "public-key": qs.get("publicKey", ""),
        "udp": True,
        "mtu": int(qs.get("mtu", "1280")),
    }
    if qs.get("presharedKey"):
        node["pre-shared-key"] = qs["presharedKey"]

    if qs.get("obfs") == "amneziawg" and qs.get("obfsParam"):
        try:
            raw_obfs = json.loads(qs["obfsParam"])
        except Exception:
            raw_obfs = {}
        if isinstance(raw_obfs, dict) and raw_obfs:
            awg_opts: Dict[str, Any] = {}
            is_v3 = any(
                k in raw_obfs
                for k in ("header_protection_key", "content_padding_addition", "random_trailers")
            )
            awg_opts["version"] = 3 if is_v3 else 2
            for k, v in raw_obfs.items():
                lk = k.lower()
                awg_opts[lk] = _coerce_awg_val(lk, v)
            node["amnezia-wg-option"] = awg_opts

    return node


# =====================================================================
# High-Level Builders (from base64 /sub cache OR direct VPS config files)
# =====================================================================
def build_mihomo_proxies_from_uris(
    uris: Iterable[str],
    include_awg: bool = False,
    include_tt_h3: bool = True,
    include_relays: bool = True,
    exclude_hosts: Iterable[str] = (),
) -> List[Dict[str, Any]]:
    """Convert a list of subscription URIs into Mihomo proxy dicts (deduplicated by name)."""
    proxies: List[Dict[str, Any]] = []
    seen_names: Dict[str, int] = {}
    excluded_set = {str(h).strip().lower() for h in exclude_hosts if str(h).strip()}

    def _is_relay_node(item: Dict[str, Any]) -> bool:
        name_low = str(item.get("name") or "").lower()
        if "spb relay" in name_low or "spb transit" in name_low:
            return True
        srv_low = str(item.get("server") or "").strip().lower()
        if srv_low and srv_low in excluded_set:
            return True
        return False

    def _add(item: Optional[Dict[str, Any]]) -> None:
        if not item or not item.get("name"):
            return
        if not include_relays and _is_relay_node(item):
            return
        base_name = str(item["name"])
        cnt = seen_names.get(base_name, 0)
        seen_names[base_name] = cnt + 1
        if cnt > 0:
            item["name"] = f"{base_name} #{cnt + 1}"
        proxies.append(item)

    for raw in uris:
        uri = raw.strip()
        if not uri or uri.startswith("#"):
            continue
        low = uri.lower()
        if low.startswith("vless://"):
            _add(vless_uri_to_mihomo(uri))
        elif low.startswith("trojan://"):
            _add(trojan_uri_to_mihomo(uri))
        elif low.startswith("ss://"):
            _add(ss_uri_to_mihomo(uri))
        elif low.startswith(("hysteria2://", "hy2://")):
            _add(hysteria2_uri_to_mihomo(uri))
        elif low.startswith("tt://"):
            for tt_node in tt_uri_to_mihomo(uri, include_h3=include_tt_h3):
                _add(tt_node)
        elif include_awg and low.startswith("wg://"):
            _add(wg_uri_to_mihomo(uri))

    return proxies


def build_mihomo_yaml_from_sub_b64(
    sub_b64: str,
    include_awg: bool = False,
    include_tt_h3: bool = True,
    include_relays: bool = True,
    exclude_hosts: Iterable[str] = (),
) -> str:
    """Decode an `e0f_sub_server.py` base64 profile cache and render Mihomo YAML."""
    padded = sub_b64.strip() + "=" * (-len(sub_b64.strip()) % 4)
    decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
    proxies = build_mihomo_proxies_from_uris(
        decoded.splitlines(),
        include_awg=include_awg,
        include_tt_h3=include_tt_h3,
        include_relays=include_relays,
        exclude_hosts=exclude_hosts,
    )
    return render_mihomo_yaml(proxies)


def build_relay_mihomo_proxies(
    xray_cfg_path: Path = Path("/usr/local/etc/xray/config.json"),
    hy2_cfg_path: Path = Path("/etc/hysteria/config.yaml"),
    relay_host: str = "",
    ws_host: str = "origin.xankrug.space",
    configured_pbk: str = "",
    derive_pbk_fn: Optional[Callable[[str], str]] = None,
) -> List[Dict[str, Any]]:
    """Direct builder from VPS Xray + Hysteria2 config files (optional standalone helper)."""
    proxies: List[Dict[str, Any]] = []
    host = relay_host or ws_host

    if xray_cfg_path.exists():
        cfg = json.loads(xray_cfg_path.read_text(encoding="utf-8"))
        for ib in cfg.get("inbounds", []):
            if not isinstance(ib, dict):
                continue
            proto = str(ib.get("protocol") or "").lower()
            port = int(ib.get("port") or 0)
            settings = ib.get("settings") or {}
            stream = ib.get("streamSettings") or {}
            net = str(stream.get("network") or "tcp").lower()
            sec = str(stream.get("security") or "none").lower()

            if proto == "vless":
                clients = settings.get("clients") or []
                if not clients or not clients[0].get("id"):
                    continue
                uid = str(clients[0]["id"])
                flow = str(clients[0].get("flow") or "")

                if sec == "reality":
                    rs = stream.get("realitySettings") or {}
                    sni = (rs.get("serverNames") or ["yandex.ru"])[0]
                    sid = (rs.get("shortIds") or [""])[0]
                    pbk = configured_pbk or (derive_pbk_fn(str(rs.get("privateKey") or "")) if derive_pbk_fn else "")
                    node: Dict[str, Any] = {
                        "type": "vless",
                        "server": host,
                        "port": port,
                        "uuid": uid,
                        "udp": True,
                        "tls": True,
                        "servername": sni,
                        "client-fingerprint": "chrome",
                        "reality-opts": {"public-key": pbk, "short-id": sid},
                    }
                    if port == 8443:
                        node["name"] = "🇷🇺 SPB Relay (VLESS)"
                        node["network"] = "tcp"
                        if flow:
                            node["flow"] = flow
                    elif port == 8444:
                        node["name"] = "🇷🇺 SPB Relay 8444 (RU Reality)"
                        node["network"] = "tcp"
                        if flow:
                            node["flow"] = flow
                    elif port == 8445:
                        xhttp = stream.get("xhttpSettings") or stream.get("splithttpSettings") or {}
                        node["name"] = "🇷🇺 SPB Relay 8445 (XHTTP)"
                        node["network"] = "xhttp"
                        node["xhttp-opts"] = {
                            "path": str(xhttp.get("path") or "/xhttp-relay"),
                            "mode": str(xhttp.get("mode") or "auto"),
                        }
                    elif port == 8447:
                        grpc = stream.get("grpcSettings") or {}
                        node["name"] = "🇷🇺 SPB Relay gRPC (VLESS)"
                        node["network"] = "grpc"
                        node["grpc-opts"] = {"grpc-service-name": str(grpc.get("serviceName") or "grpc-relay")}
                    else:
                        continue
                    proxies.append(node)
                elif net == "ws":
                    ws = stream.get("wsSettings") or {}
                    proxies.append({
                        "name": "🇷🇺 SPB Relay WS+TLS",
                        "type": "vless",
                        "server": ws_host,
                        "port": 443,
                        "uuid": uid,
                        "udp": True,
                        "tls": True,
                        "servername": ws_host,
                        "client-fingerprint": "chrome",
                        "network": "ws",
                        "ws-opts": {"path": str(ws.get("path") or "/vless-ws"), "headers": {"Host": ws_host}},
                    })

            elif proto == "trojan" and net == "ws":
                clients = settings.get("clients") or []
                if not clients or not clients[0].get("password"):
                    continue
                ws = stream.get("wsSettings") or {}
                proxies.append({
                    "name": "🇷🇺 SPB Relay WS+TLS (Trojan)",
                    "type": "trojan",
                    "server": ws_host,
                    "port": 443,
                    "password": str(clients[0]["password"]),
                    "udp": True,
                    "sni": ws_host,
                    "client-fingerprint": "chrome",
                    "network": "ws",
                    "ws-opts": {"path": str(ws.get("path") or "/trojan-ws"), "headers": {"Host": ws_host}},
                })

            elif proto == "shadowsocks" and port:
                method = str(settings.get("method") or "")
                pwd = str(settings.get("password") or "")
                if method and pwd:
                    proxies.append({
                        "name": f"🇷🇺 SPB Relay {port} (SS)",
                        "type": "ss",
                        "server": host,
                        "port": port,
                        "cipher": method,
                        "password": pwd,
                        "udp": True,
                    })

    if hy2_cfg_path.exists():
        text = hy2_cfg_path.read_text(encoding="utf-8", errors="replace")
        m_port = re.search(r"^\s*listen:\s*.*?:(\d+)\s*$", text, flags=re.MULTILINE)
        hy2_port = int(m_port.group(1)) if m_port else 8449
        m_auth = re.search(r"^\s*auth:\s*(?:\n[ \t]+.*)*?\n[ \t]+password:\s*[\"']?([^\s\"'#]+)[\"']?", text, flags=re.MULTILINE)
        m_obfs = re.search(r"^\s*salamander:\s*(?:\n[ \t]+.*)*?\n[ \t]+password:\s*[\"']?([^\s\"'#]+)[\"']?", text, flags=re.MULTILINE)
        if m_auth:
            hy2_node: Dict[str, Any] = {
                "name": "🇷🇺 SPB Relay (Hysteria2)",
                "type": "hysteria2",
                "server": host,
                "port": hy2_port,
                "password": m_auth.group(1),
                "sni": "yandex.ru",
                "skip-cert-verify": True,
                "alpn": ["h3"],
            }
            if m_obfs:
                hy2_node["obfs"] = "salamander"
                hy2_node["obfs-password"] = m_obfs.group(1)
            proxies.append(hy2_node)

    return proxies


# =====================================================================
# Dependency-Free YAML Serializer (Valid YAML 1.2 for Mihomo)
# =====================================================================
def _yaml_scalar(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if val is None:
        return "null"
    s = str(val)
    return json.dumps(s, ensure_ascii=False)


def _dump_mapping(d: Dict[str, Any], indent: int) -> List[str]:
    pad = " " * indent
    lines: List[str] = []
    for k, v in d.items():
        if isinstance(v, dict):
            lines.append(f"{pad}{k}:")
            lines.extend(_dump_mapping(v, indent + 2))
        elif isinstance(v, list):
            if all(not isinstance(x, (dict, list)) for x in v):
                items = ", ".join(_yaml_scalar(x) for x in v)
                lines.append(f"{pad}{k}: [{items}]")
            else:
                lines.append(f"{pad}{k}:")
                for x in v:
                    if isinstance(x, dict):
                        sub = _dump_mapping(x, indent + 4)
                        if sub:
                            lines.append(f"{pad}  - {sub[0].lstrip()}")
                            lines.extend(sub[1:])
                    else:
                        lines.append(f"{pad}  - {_yaml_scalar(x)}")
        else:
            lines.append(f"{pad}{k}: {_yaml_scalar(v)}")
    return lines


def render_mihomo_yaml(proxies: List[Dict[str, Any]]) -> str:
    """Serialize a list of Mihomo proxy dicts into a valid `proxies:` YAML provider file."""
    if not proxies:
        return "proxies: []\n"
    lines = ["proxies:"]
    for node in proxies:
        sub = _dump_mapping(node, 4)
        if sub:
            lines.append(f"  - {sub[0].lstrip()}")
            lines.extend(sub[1:])
    return "\n".join(lines) + "\n"
