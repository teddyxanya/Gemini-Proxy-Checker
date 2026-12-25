#!/usr/bin/env python3
"""
EU Node Connectivity & Latency Checker for Local Xray Cascade Proxy.

Tests non-RU subscription nodes (VLESS, Trojan, Shadowsocks) via ephemeral
Xray instances against:
  1. https://www.gstatic.com/generate_204 (connectivity + latency in ms)
  2. https://api.telegram.org (Telegram API reachability)

Sorts healthy EU nodes by lowest latency ascending, updates
/root/xray/config.json (auto-1..5 with burstObservatory + leastLoad), and
writes checker_state.json. Does NOT touch shadowrocket.conf.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import requests

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("eu-node-checker")

EXCLUDED_KEYWORDS = ("spb", "russia", "transit", "relay")
EXCLUDED_HOSTS = {"127.0.0.1", "localhost"}


def _refresh_excluded_hosts() -> None:
    for key in ("RELAY_PUBLIC_HOST", "VPS_IP"):
        val = (os.getenv(key) or "").strip()
        if val:
            EXCLUDED_HOSTS.add(val)


def load_env_file(env_path: Path = Path(".env")) -> None:
    if not env_path.exists():
        _refresh_excluded_hosts()
        return
    with env_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v
    _refresh_excluded_hosts()


def get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def fetch_subscription(sub_url: str) -> list[str]:
    logger.info("Fetching subscription...")
    headers = {"User-Agent": "Shadowrocket/2.2.35"}
    resp = None
    for attempt in range(4):
        try:
            resp = requests.get(sub_url, headers=headers, timeout=15)
            if resp.status_code == 200:
                break
            time.sleep(2)
        except Exception:
            if attempt == 3:
                raise
            time.sleep(2)
    if resp is not None:
        resp.raise_for_status()

    raw = resp.text.strip()
    try:
        padded = raw + "=" * (-len(raw) % 4)
        decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
    except Exception:
        decoded = raw

    nodes = [line.strip() for line in decoded.splitlines() if line.strip()]
    logger.info(f"Loaded {len(nodes)} proxy nodes from subscription.")
    return nodes


def is_excluded_node(uri: str, tag: str) -> bool:
    tag_l = (tag or "").lower()
    if any(k in tag_l for k in EXCLUDED_KEYWORDS):
        return True
    try:
        host = (urllib.parse.urlparse(uri).hostname or "").lower()
    except Exception:
        return True
    if not host or host in EXCLUDED_HOSTS:
        return True
    return False


def parse_node_xray(uri: str) -> tuple[Optional[str], Optional[list]]:
    try:
        parsed = urllib.parse.urlparse(uri)
    except Exception:
        return None, None
    scheme = parsed.scheme.lower()
    tag = urllib.parse.unquote(parsed.fragment) or "Unnamed"

    if scheme == "vless":
        uuid = parsed.username
        host = parsed.hostname
        port = parsed.port or 443
        if not uuid or not host:
            return None, None
        qs = urllib.parse.parse_qs(parsed.query)
        security = qs.get("security", ["none"])[0].lower()
        net = qs.get("type", ["tcp"])[0].lower()
        sni = qs.get("sni", [host])[0]
        fp = qs.get("fp", ["chrome"])[0]
        flow = qs.get("flow", [""])[0]

        stream_settings: dict = {"network": net}
        if security == "reality":
            stream_settings["security"] = "reality"
            stream_settings["realitySettings"] = {
                "serverName": sni,
                "fingerprint": fp,
                "publicKey": qs.get("pbk", [""])[0],
                "shortId": qs.get("sid", [""])[0],
                "spiderX": qs.get("spx", ["/"])[0],
            }
        elif security == "tls":
            stream_settings["security"] = "tls"
            stream_settings["tlsSettings"] = {"serverName": sni, "fingerprint": fp}

        if net in ("xhttp", "splithttp"):
            stream_settings["xhttpSettings"] = {
                "path": qs.get("path", ["/"])[0],
                "host": qs.get("host", [""])[0],
                "mode": qs.get("mode", ["auto"])[0],
            }
        elif net == "ws":
            host_header = qs.get("host", [""])[0]
            stream_settings["wsSettings"] = {
                "path": qs.get("path", ["/"])[0],
                "headers": {"Host": host_header} if host_header else {},
            }
        elif net == "grpc":
            stream_settings["grpcSettings"] = {
                "serviceName": qs.get("serviceName", [""])[0]
            }

        stream_settings["sockopt"] = {"dialerProxy": "fragment-out"}
        outbound = {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": host,
                    "port": port,
                    "users": [{"id": uuid, "encryption": "none", "flow": flow}],
                }]
            },
            "streamSettings": stream_settings,
        }
        fragment_outbound = {
            "tag": "fragment-out",
            "protocol": "freedom",
            "settings": {"fragment": {"packets": "tlshello", "length": "50-100", "interval": "10-20"}},
        }
        return tag, [outbound, fragment_outbound, {"tag": "direct", "protocol": "freedom", "settings": {}}]

    if scheme == "trojan":
        password = parsed.username
        host = parsed.hostname
        port = parsed.port or 443
        if not password or not host:
            return None, None
        qs = urllib.parse.parse_qs(parsed.query)
        sni = qs.get("sni", [host])[0]
        net = qs.get("type", ["tcp"])[0].lower()
        fp = qs.get("fp", ["chrome"])[0]
        stream_settings = {
            "network": net,
            "security": "tls",
            "tlsSettings": {"serverName": sni, "fingerprint": fp},
        }
        if net == "ws":
            host_header = qs.get("host", [""])[0]
            stream_settings["wsSettings"] = {
                "path": qs.get("path", ["/"])[0],
                "headers": {"Host": host_header} if host_header else {},
            }
        outbound = {
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {"servers": [{"address": host, "port": port, "password": password}]},
            "streamSettings": stream_settings,
        }
        return tag, [outbound, {"tag": "direct", "protocol": "freedom", "settings": {}}]

    if scheme == "ss":
        user_info = parsed.netloc.split("@")[0]
        server_info = parsed.netloc.split("@")[1] if "@" in parsed.netloc else ""
        if not server_info:
            try:
                padded = user_info + "=" * (-len(user_info) % 4)
                decoded = base64.urlsafe_b64decode(padded.encode()).decode()
                if "@" in decoded:
                    user_info, server_info = decoded.split("@", 1)
            except Exception:
                return None, None
        try:
            if not server_info and parsed.hostname:
                host, port = parsed.hostname, parsed.port
            else:
                host, port_str = server_info.split(":", 1)
                port = int(port_str.split("/")[0])
        except Exception:
            return None, None

        if ":" in user_info:
            method, password = user_info.split(":", 1)
        else:
            try:
                padded = user_info + "=" * (-len(user_info) % 4)
                decoded = base64.urlsafe_b64decode(padded.encode()).decode()
                method, password = decoded.split(":", 1)
            except Exception:
                return None, None

        outbound = {
            "tag": "proxy",
            "protocol": "shadowsocks",
            "settings": {"servers": [{"address": host, "port": port, "method": method, "password": password}]},
        }
        return tag, [outbound, {"tag": "direct", "protocol": "freedom", "settings": {}}]

    return None, None


def test_node_latency(outbounds: list, timeout: int = 7) -> tuple[bool, Optional[int], str]:
    """Spawn ephemeral Xray instance and test generate_204 latency + Telegram API reachability."""
    xray_bin = os.getenv("XRAY_BIN", "/usr/local/bin/xray")
    if not os.path.exists(xray_bin):
        return False, None, "Xray binary missing"

    port = get_free_port()
    tmp_fd, tmp_path = tempfile.mkstemp(prefix="xray_chk_", suffix=".json")
    os.close(tmp_fd)
    config = {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "port": port,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
        }],
        "outbounds": outbounds,
    }
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(config, f)

    proc = None
    try:
        proc = subprocess.Popen([xray_bin, "run", "-c", tmp_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.9)
        proxies = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}

        t0 = time.monotonic()
        r_204 = requests.get("https://www.gstatic.com/generate_204", proxies=proxies, timeout=timeout)
        latency_ms = int((time.monotonic() - t0) * 1000)
        if r_204.status_code not in (200, 204):
            return False, None, f"204 HTTP {r_204.status_code}"

        r_tg = requests.get("https://api.telegram.org", proxies=proxies, timeout=timeout)
        if not (200 <= r_tg.status_code < 500):
            return False, None, f"TG HTTP {r_tg.status_code}"

        return True, latency_ms, f"{latency_ms}ms (TG HTTP {r_tg.status_code})"
    except Exception as exc:
        return False, None, type(exc).__name__
    finally:
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass


def update_xray_client_config(
    passed: list[tuple[int, str, str]],
    xray_conf_path: Path = Path("/root/xray/config.json"),
) -> bool:
    """Update /root/xray/config.json with top 5 fastest EU nodes (burstObservatory + leastLoad)."""
    if not passed:
        logger.warning("0 passing EU nodes — refusing to overwrite /root/xray/config.json.")
        return False
    if not xray_conf_path.exists():
        logger.warning(f"{xray_conf_path} not found — skipping Docker Xray config update.")
        return False

    auto_outbounds = []
    seen_hosts = set()
    for _, uri, tag in sorted(passed, key=lambda x: x[0]):
        if is_excluded_node(uri, tag):
            continue
        parsed_uri = urllib.parse.urlparse(uri)
        if parsed_uri.scheme.lower() not in ("vless", "trojan"):
            continue
        _, outbounds = parse_node_xray(uri)
        if not outbounds:
            continue
        ob = json.loads(json.dumps(outbounds[0]))
        if isinstance(ob.get("streamSettings"), dict):
            ob["streamSettings"].pop("sockopt", None)
        host_key = f"{parsed_uri.hostname}:{parsed_uri.port}"
        if host_key in seen_hosts:
            continue
        seen_hosts.add(host_key)
        ob["tag"] = f"auto-{len(auto_outbounds) + 1}"
        auto_outbounds.append(ob)
        if len(auto_outbounds) >= 5:
            break

    if not auto_outbounds:
        logger.warning("No suitable EU Xray candidates found.")
        return False

    new_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "http-in",
            "port": 1080,
            "listen": "0.0.0.0",
            "protocol": "http",
            "settings": {"allowTransparent": False},
        }],
        "burstObservatory": {
            "subjectSelector": ["auto-"],
            "pingConfig": {
                "destination": "https://www.gstatic.com/generate_204",
                "connectivity": "http://cp.cloudflare.com/generate_204",
                "interval": "5m",
                "sampling": 2,
                "timeout": "8s",
            },
        },
        "outbounds": auto_outbounds + [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "routing": {
            "domainStrategy": "AsIs",
            "balancers": [{
                "tag": "auto-balancer",
                "selector": ["auto-"],
                "strategy": {"type": "leastLoad", "settings": {"expected": 1}},
                "fallbackTag": "direct",
            }],
            "rules": [{
                "type": "field",
                "inboundTag": ["http-in"],
                "balancerTag": "auto-balancer",
            }],
        },
    }

    new_json = json.dumps(new_cfg, ensure_ascii=False, indent=2)
    try:
        if xray_conf_path.read_text(encoding="utf-8").strip() == new_json.strip():
            logger.info("Docker Xray config already up to date.")
            return True
    except Exception:
        pass

    tmp_path = xray_conf_path.with_name(xray_conf_path.stem + ".tmp.json")
    tmp_path.write_text(new_json, encoding="utf-8")

    xray_bin = "/usr/local/bin/xray" if Path("/usr/local/bin/xray").exists() else "xray"
    try:
        res = subprocess.run([xray_bin, "run", "-test", "-c", str(tmp_path)], capture_output=True, text=True, timeout=15)
        if res.returncode != 0:
            logger.error(f"Generated Xray config failed validation: {res.stderr or res.stdout}")
            tmp_path.unlink(missing_ok=True)
            return False
    except Exception as exc:
        logger.warning(f"Could not validate Xray config ({exc}), skipping update.")
        tmp_path.unlink(missing_ok=True)
        return False

    bak_path = xray_conf_path.with_suffix(".json.bak")
    if not bak_path.exists():
        try:
            bak_path.write_text(xray_conf_path.read_text(encoding="utf-8"), encoding="utf-8")
        except Exception:
            pass

    os.replace(tmp_path, xray_conf_path)
    logger.info(f"Updated {xray_conf_path} with {len(auto_outbounds)} fastest EU nodes.")
    try:
        subprocess.run(["docker", "restart", "xray"], capture_output=True, timeout=20, check=True)
        logger.info("Restarted Docker container 'xray'.")
    except Exception as exc:
        logger.error(f"Failed to restart docker container 'xray': {exc}")
        return False
    return True


def main() -> int:
    load_env_file()
    sub_url = os.getenv("SUB_URL", "").strip()
    if not sub_url:
        logger.error("SUB_URL is not set in environment or .env!")
        return 1

    quick_check = os.getenv("QUICK_CHECK", "0") == "1"
    quick_nodes = {n.strip() for n in os.getenv("QUICK_NODES", "").split(",") if n.strip()}
    state_file = Path("checker_state.json")

    raw_nodes = fetch_subscription(sub_url)
    candidates: list[tuple[str, str, list]] = []
    for uri in raw_nodes:
        if urllib.parse.urlparse(uri).scheme.lower() not in ("vless", "trojan"):
            continue
        tag, outbounds = parse_node_xray(uri)
        if not tag or not outbounds:
            continue
        if is_excluded_node(uri, tag):
            continue
        if quick_check and quick_nodes and tag not in quick_nodes:
            continue
        candidates.append((tag, uri, outbounds))

    logger.info(f"Testing {len(candidates)} EU node(s) ({'QUICK' if quick_check else 'FULL'} mode)...")
    passed: list[tuple[int, str, str]] = []
    failed_tags: list[str] = []

    for idx, (tag, uri, outbounds) in enumerate(candidates, 1):
        ok, latency_ms, desc = test_node_latency(outbounds)
        if ok and latency_ms is not None:
            logger.info(f"  [{idx}/{len(candidates)}] PASS {tag}: {desc}")
            passed.append((latency_ms, uri, tag))
        else:
            logger.info(f"  [{idx}/{len(candidates)}] FAIL {tag}: {desc}")
            failed_tags.append(tag)

    passed.sort(key=lambda x: x[0])
    if quick_check:
        if failed_tags or (quick_nodes and not passed):
            logger.warning(f"Quick check failed for {len(failed_tags)} node(s): {failed_tags}")
            return 1
        logger.info(f"Quick check OK: all {len(passed)} active EU nodes healthy.")
        return 0

    top_tags = [tag for _, _, tag in passed[:5]]
    latencies = {tag: ms for ms, _, tag in passed}
    logger.info(f"Summary: {len(passed)}/{len(candidates)} healthy EU nodes. Top 5: {top_tags}")

    if passed:
        update_xray_client_config(passed)
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        state_data = {
            "nodes": top_tags,
            "web": top_tags,
            "latencies": latencies,
            "updated_at": now_str,
            "last_check": now_str,
        }
        state_file.write_text(json.dumps(state_data, ensure_ascii=False, indent=2), encoding="utf-8")
        logger.info(f"Saved {state_file} with {len(top_tags)} EU nodes.")
    else:
        logger.warning("0 passing EU nodes — keeping existing checker_state.json and /root/xray/config.json.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
