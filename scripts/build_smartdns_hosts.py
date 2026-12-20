#!/usr/bin/env python3
"""
Generate a Shadowrocket `[Host]` file (or secret-free template) for e0f.cx
Smart DNS per-domain routing from maintained, verified GitHub domain lists.

Usage:
    # Generate secret-free template, DOMAIN-SET list, and Shadowrocket module
    python3 scripts/build_smartdns_hosts.py

    # Generate a ready-to-use local doheof.conf with your personal Smart DNS server
    python3 scripts/build_smartdns_hosts.py --server <IP_OR_DOH_URL> --output doheof.conf

Notes:
    - The generated file intentionally contains ONLY a `[Host]` section
      (no `[General] dns-server = ...`) so unrelated sites keep using clean
      default DNS configured in `shadowrocket.conf`.
    - Do NOT commit your personal `doheof.conf` (it is listed in `.gitignore`).
"""

from __future__ import annotations

import argparse
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PLACEHOLDER = "<SMART_DNS_SERVER>"

V2FLY_BASE = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"
ROSCOMVPN_BASE = "https://raw.githubusercontent.com/hydraponique/roscomvpn-geosite/master/data/"
BLACKMATRIX7_BASE = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Shadowrocket/"
ITDOG_BASE = "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/"

# Verified HTTP 200 upstream sources mapped to official e0f.cx Smart DNS categories.
V2FLY_SERVICES = {
    "ai": [
        "category-ai-!cn",
        "google-gemini",
    ],
    "dev": [
        "adobe",
        "atlassian",
        "canva",
        "coursera",
        "docker",
        "figma",
        "github",
        "gitlab",
        "hashicorp",
        "jetbrains",
        "jsdelivr",
        "mongodb",
        "netlify",
        "notion",
        "npmjs",
        "salesforce",
        "sentry",
        "slack",
        "trello",
        "vercel",
    ],
    "gaming": [
        "2kgames",
        "ea",
        "epicgames",
        "gog",
        "nintendo",
        "origin",
        "playstation",
        "riot",
        "rockstar",
        "steam",
        "supercell",
        "ubisoft",
        "xbox",
    ],
    "other": [
        "gravatar",
        "intel",
        "patreon",
    ],
    "payments": [
        "stripe",
    ],
    "streaming": [
        "dazn",
        "deezer",
        "disney",
        "hulu",
        "netflix",
        "soundcloud",
        "spotify",
        "tidal",
        "twitch",
    ],
}

ITDOG_SERVICES = {
    "ai": [
        "google_ai.lst",
    ],
}

ROSCOMVPN_SERVICES = {
    "ai": [
        "google-deepmind",
    ],
}

BLACKMATRIX7_SERVICES = {
    "ai": [
        "Copilot/Copilot.list",
        "Gemini/Gemini.list",
    ],
    "streaming": [
        "ParamountPlus/ParamountPlus.list",
        "Peacock/Peacock.list",
        "HuluUSA/HuluUSA.list",
    ],
}

# Small explicit seed list for e0f.cx Smart DNS services without standalone upstream files.
SEED_SUFFIX_DOMAINS = {
    "ai": [
        "character.ai",
        "codeium.com",
        "cognition.ai",
        "devin.ai",
        "deepl.com",
        "deepwiki.com",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "genspark.ai",
        "mistral.ai",
        "ogs.google.com",
        "openrouter.ai",
        "runwayml.com",
        "suno.com",
        "suno.ai",
    ],
    "dev": [
        "grammarly.com",
        "miro.com",
        "pypi.org",
        "files.pythonhosted.org",
        "zapier.com",
        "antigravity.google",
        "cloudcode-pa.googleapis.com",
    ],
    "files": [
        "wetransfer.com",
        "we.tl",
    ],
    "gaming": [
        "bungie.net",
        "playfab.com",
        "playfabapi.com",
        "psn.net",
    ],
    "other": [
        "bumble.com",
        "expedia.com",
        "onetrust.com",
        "cookielaw.org",
        "rokt.com",
    ],
    "payments": [
        "profitwell.com",
    ],
    "streaming": [
        "crunchyroll.com",
    ],
}

# Domains kept on clean/RU DNS in shadowrocket.conf `[Host]`, plus shared CDN/analytics
# and broad Google endpoints that can cause RU-IP geo leaks or split non-e0f traffic.
EXCLUDED_TLDS = (".ru", ".su", ".by", ".xn--p1ai", ".рф")
EXCLUDED_SUFFIXES = (
    "bitrix24.com",
    "rubetek.net",
    "rubetek.com",
    "testflight.apple.com",
    # Shared Cloudflare/analytics/telemetry/widget domains (keep AI-specific gateway.ai.cloudflare.com / openai.com.cdn.cloudflare.net)
    "challenges.cloudflare.com",
    "static.cloudflareinsights.com",
    "intercom.io",
    "intercomcdn.com",
    "segment.io",
    "browser-intake-datadoghq.com",
    "http-intake.logs.us5.datadoghq.com",
    "self.events.data.microsoft.com",
    "location.microsoft.com",
    "firebaseinstallations.googleapis.com",
    "trustedanalytics.com",
    "trustedanalytics.net",
    "snap-telemetry.io",
    # Broad non-AI Google endpoints (RU-IP leak risk)
    "suggestqueries.google.com",
    "apis.google.com",
    "clients6.google.com",
    "lookerstudio.google.com",
)

# Skip overly broad Google / Apple / Microsoft root domains if an upstream list ever adds them.
OVERBROAD_ROOTS = {
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "apple.com",
    "icloud.com",
    "microsoft.com",
    "live.com",
    "amazon.com",
    "amazonaws.com",
    "cloudflare.com",
}

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")


def fetch_text(url: str, timeout: int = 20) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Gemini-Proxy-Checker/2.4"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def normalize_domain(raw: str) -> str | None:
    d = raw.strip().lower().lstrip("*.")
    d = d.rstrip(".")
    if not d or not DOMAIN_RE.match(d):
        return None
    if d.endswith(EXCLUDED_TLDS) or d in ("ru", "su", "by", "xn--p1ai"):
        return None
    if d in OVERBROAD_ROOTS:
        return None
    for ex in EXCLUDED_SUFFIXES:
        if d == ex or d.endswith("." + ex):
            return None
    return d


def parse_v2fly(
    name: str,
    suffix_out: set[str],
    exact_out: set[str],
    visited: set[str],
    cache: dict[str, str],
) -> None:
    if name in visited:
        return
    visited.add(name)

    url = V2FLY_BASE + name
    text = cache.get(url)
    if text is None:
        text = fetch_text(url)
        cache[url] = text

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        token = parts[0]
        attrs = {p.lower() for p in parts[1:] if p.startswith("@")}
        if "@ads" in attrs:
            continue

        if token.startswith("include:"):
            inc = token.split(":", 1)[1].strip()
            if inc:
                parse_v2fly(inc, suffix_out, exact_out, visited, cache)
        elif token.startswith("regexp:") or token.startswith("keyword:"):
            continue
        elif token.startswith("full:"):
            dom = normalize_domain(token.split(":", 1)[1])
            if dom:
                exact_out.add(dom)
        elif token.startswith("domain:"):
            dom = normalize_domain(token.split(":", 1)[1])
            if dom:
                suffix_out.add(dom)
        else:
            dom = normalize_domain(token)
            if dom:
                suffix_out.add(dom)


def parse_roscomvpn(url: str, suffix_out: set[str], exact_out: set[str]) -> None:
    text = fetch_text(url)
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("full:"):
            dom = normalize_domain(line.split(":", 1)[1])
            if dom:
                exact_out.add(dom)
        elif line.startswith("domain:"):
            dom = normalize_domain(line.split(":", 1)[1])
            if dom:
                suffix_out.add(dom)
        elif not line.startswith(("regexp:", "keyword:", "include:")):
            dom = normalize_domain(line)
            if dom:
                suffix_out.add(dom)


def parse_plain_list(url: str, suffix_out: set[str]) -> None:
    text = fetch_text(url)
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        dom = normalize_domain(line)
        if dom:
            suffix_out.add(dom)


def parse_blackmatrix7(url: str, suffix_out: set[str], exact_out: set[str]) -> None:
    text = fetch_text(url)
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or "," not in line:
            continue
        kind, value = [x.strip() for x in line.split(",", 1)]
        value = value.split(",", 1)[0].strip()
        kind_u = kind.upper()
        if kind_u == "DOMAIN-SUFFIX":
            dom = normalize_domain(value)
            if dom:
                suffix_out.add(dom)
        elif kind_u == "DOMAIN":
            dom = normalize_domain(value)
            if dom:
                exact_out.add(dom)


def compact_domains(suffixes: set[str], exacts: set[str]) -> tuple[list[str], list[str]]:
    """Remove redundant child suffixes and exact hosts already covered by a parent suffix."""
    kept_suffixes: set[str] = set()
    # Sort shortest (fewest labels) first so parents are accepted before children.
    for d in sorted(suffixes, key=lambda s: (s.count("."), s)):
        covered = False
        labels = d.split(".")
        for i in range(1, len(labels)):
            parent = ".".join(labels[i:])
            if parent in kept_suffixes:
                covered = True
                break
        if not covered:
            kept_suffixes.add(d)

    kept_exacts: set[str] = set()
    for d in exacts:
        if d in kept_suffixes:
            continue
        covered = False
        labels = d.split(".")
        for i in range(1, len(labels)):
            parent = ".".join(labels[i:])
            if parent in kept_suffixes:
                covered = True
                break
        if not covered:
            kept_exacts.add(d)

    return sorted(kept_suffixes), sorted(kept_exacts)


def build_hosts_content(
    suffix_domains: list[str],
    exact_domains: list[str],
    server: str,
) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# e0f.cx Smart DNS per-domain routing for Shadowrocket",
        f"# Generated: {timestamp}",
        f"# Suffix domains: {len(suffix_domains)} | Exact domains: {len(exact_domains)}",
        "#",
        "# IMPORTANT:",
        "# - Keep ONLY `[Host]` in your local `doheof.conf`.",
        "# - Do NOT add `[General] dns-server = ...` here, or Smart DNS will hijack ALL sites.",
        "# - Replace <SMART_DNS_SERVER> with your personal e0f.cx Smart DNS IP or DoH URL",
        "#   (e.g. `1.2.3.4` or `https://your-personal-doh-endpoint/dns-query`).",
        "# - Save locally as `doheof.conf` next to `shadowrocket.conf` (never commit it!).",
        "",
        "[Host]",
    ]
    for d in suffix_domains:
        lines.append(f"{d} = server:{server}")
        lines.append(f"*.{d} = server:{server}")
    for d in exact_domains:
        lines.append(f"{d} = server:{server}")
    return "\n".join(lines) + "\n"


def build_domain_set_content(suffix_domains: list[str], exact_domains: list[str]) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# e0f.cx Smart DNS DOMAIN-SET for Shadowrocket [Rule]",
        f"# Generated: {timestamp}",
        f"# Suffix domains (.domain): {len(suffix_domains)} | Exact domains (domain): {len(exact_domains)}",
        "# Usage in shadowrocket.conf [Rule]:",
        "#   DOMAIN-SET,https://raw.githubusercontent.com/teddyxanya/Gemini-Proxy-Checker/main/smartdns_direct.list,DIRECT",
    ]
    for d in suffix_domains:
        lines.append(f".{d}")
    for d in exact_domains:
        lines.append(d)
    return "\n".join(lines) + "\n"


def build_module_content(suffix_domains: list[str], exact_domains: list[str]) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "#!name=e0f Smart DNS",
        "#!desc=Routes official e0f.cx Smart DNS services (7 categories) via your custom Smart DNS server.",
        "#!arguments=SmartDNS:https://dns.google/dns-query",
        "#!arguments-desc=SmartDNS:\\nPaste your Smart DNS URL (https://... DoH) or plain IP (no commas). Change anytime in module settings.",
        f"# Generated: {timestamp}",
        f"# Suffix domains: {len(suffix_domains)} | Exact domains: {len(exact_domains)}",
        "",
        "[Rule]",
        "# Route all 7 e0f.cx Smart DNS categories DIRECT while module is enabled",
        "DOMAIN-SET,https://raw.githubusercontent.com/teddyxanya/Gemini-Proxy-Checker/main/smartdns_direct.list,DIRECT",
        "",
        "[Host]",
    ]
    for d in suffix_domains:
        lines.append(f"{d} = server:{{{{{{SmartDNS}}}}}}")
        lines.append(f"*.{d} = server:{{{{{{SmartDNS}}}}}}")
    for d in exact_domains:
        lines.append(f"{d} = server:{{{{{{SmartDNS}}}}}}")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build Shadowrocket [Host] block, DOMAIN-SET list, and .sgmodule for e0f.cx Smart DNS."
    )
    parser.add_argument(
        "--server",
        default=PLACEHOLDER,
        help=f"Smart DNS server IP or DoH URL (default: {PLACEHOLDER})",
    )
    parser.add_argument(
        "--output",
        default="doheof.conf.template",
        help="Output [Host] file path (default: doheof.conf.template)",
    )
    parser.add_argument(
        "--list-output",
        default="smartdns_direct.list",
        help="Output Shadowrocket DOMAIN-SET file path (default: smartdns_direct.list)",
    )
    parser.add_argument(
        "--module-output",
        default="smartdns.sgmodule",
        help="Output Shadowrocket .sgmodule file path (default: smartdns.sgmodule)",
    )
    args = parser.parse_args()

    all_suffixes: set[str] = set()
    all_exacts: set[str] = set()
    v2fly_cache: dict[str, str] = {}
    errors: list[str] = []

    categories = sorted(
        set(V2FLY_SERVICES)
        | set(ITDOG_SERVICES)
        | set(ROSCOMVPN_SERVICES)
        | set(BLACKMATRIX7_SERVICES)
        | set(SEED_SUFFIX_DOMAINS)
    )

    for cat in categories:
        cat_suffix: set[str] = set()
        cat_exact: set[str] = set()

        for svc in V2FLY_SERVICES.get(cat, []):
            try:
                parse_v2fly(svc, cat_suffix, cat_exact, set(), v2fly_cache)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                errors.append(f"v2fly/{svc}: {exc}")

        for lst in ITDOG_SERVICES.get(cat, []):
            url = ITDOG_BASE + lst
            try:
                parse_plain_list(url, cat_suffix)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                errors.append(f"itdog/{lst}: {exc}")

        for name in ROSCOMVPN_SERVICES.get(cat, []):
            url = ROSCOMVPN_BASE + name
            try:
                parse_roscomvpn(url, cat_suffix, cat_exact)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                errors.append(f"roscomvpn/{name}: {exc}")

        for path in BLACKMATRIX7_SERVICES.get(cat, []):
            url = BLACKMATRIX7_BASE + path
            try:
                parse_blackmatrix7(url, cat_suffix, cat_exact)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                errors.append(f"blackmatrix7/{path}: {exc}")

        for dom in SEED_SUFFIX_DOMAINS.get(cat, []):
            norm = normalize_domain(dom)
            if norm:
                cat_suffix.add(norm)

        print(f"[{cat}] raw suffixes={len(cat_suffix)}, raw exact={len(cat_exact)}")
        all_suffixes.update(cat_suffix)
        all_exacts.update(cat_exact)

    if errors:
        print("Warnings/errors while fetching upstream lists:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        if not all_suffixes and not all_exacts:
            return 1

    suffix_domains, exact_domains = compact_domains(all_suffixes, all_exacts)
    total_rules = len(suffix_domains) * 2 + len(exact_domains)
    print(
        f"Compacted: {len(suffix_domains)} suffix domains, {len(exact_domains)} exact domains "
        f"({total_rules} [Host] lines)"
    )

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(build_hosts_content(suffix_domains, exact_domains, args.server), encoding="utf-8")
    print(f"Wrote {out_path}")

    if args.list_output:
        list_path = Path(args.list_output)
        list_path.parent.mkdir(parents=True, exist_ok=True)
        list_path.write_text(build_domain_set_content(suffix_domains, exact_domains), encoding="utf-8")
        print(f"Wrote {list_path}")

    if args.module_output:
        mod_path = Path(args.module_output)
        mod_path.parent.mkdir(parents=True, exist_ok=True)
        mod_path.write_text(build_module_content(suffix_domains, exact_domains), encoding="utf-8")
        print(f"Wrote {mod_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
