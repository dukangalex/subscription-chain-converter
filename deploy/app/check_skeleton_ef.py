#!/usr/bin/env python3
"""Fail-closed guard for the converter's generated configs.

Part 1 (T569): every proxy-group in skeleton_clash.json must carry an
explicit "empty-fallback". The Mihomo core defaults a missing
empty-fallback to COMPATIBLE, which is a direct connection: a group
whose member list empties at runtime silently turns its traffic into
a direct leak. Every group is expected to pin
"empty-fallback": "REJECT" so it fails closed instead.

Part 2 (T575): the same invariant audited on GENERATED output for
the own-skeleton chain builds of landing_server (clash and
sing-box). There is no script / built-in-merge fallback any more:
a skeleton failure is fail-closed with a clear error, asserted
below. Per generated config:
  - every proxy-group carries empty-fallback: REJECT (clash);
  - every group member, rule target, DNS "#group" reference and
    rule-provider proxy reference resolves to something that exists;
  - DIRECT-bound rules stay inside the sanctioned set (the
    skeleton's own CN/private direct rules, private CIDRs, LAN
    suffixes) — in particular no public-DNS endpoint (PUBDNS_DOMAINS
    / PUBDNS_IPS) is ever direct-routed;
  - sing-box: the config parses, every referenced outbound exists,
    and direct-bound rules stay in the same sanctioned classes.

Part 4: Mihomo v1.19.35 alignment — every emitted top-level / dns /
tun / sniffer / profile / ntp / experimental / geox-url / cors field
must exist in the v1.19.35 RawConfig/RawDNS/... structs (allowlist
below, derived from config/config.go yaml tags), the generated clash
dns section must be identical to the skeleton's on every path (the
CF edition ships a byte-identical skeleton, so this is also the
cross-repo differential), fake-ip-disable-mapping is pinned false,
and snell userkey / gost-relay ws+ws-opts / vless xhttp
max-receive-buffer-per-stream survive URI/YAML/JSON input into clash
output while sing-box (no equivalent) drops those nodes cleanly.

Part 3: DNS dual-stack (IPv4+IPv6) on the same generated outputs —
clash domestic resolvers carry IPv6 endpoints tagged #DIRECT and
overseas resolvers IPv6 endpoints tagged with the main selector;
sing-box runs prefer_ipv4 with a fake-ip inet6 range and a dedicated
dns-cn6 server (CN AAAA rule ahead of the CN rule); the formerly
unreferenced dns-remote6 server and the ip_version:6 reject rule
are gone (true-chain alignment), and every DNS rule server /
domain_resolver reference resolves to an emitted server.

Usage:  python3 check_skeleton_ef.py [--skeleton-only] [skeleton.json]
Exit:   0 when every check passes, 1 otherwise.
"""
import contextlib
import io
import ipaddress
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# Representative subscription (6 nodes, 5 regions, mixed protocols) —
# the same shape the T573 audit used.
NODES = [
    "vless://00000000-0000-0000-0000-000000000001@us1.example.com:443?security=none#\U0001F1FA\U0001F1F8 US Los Angeles 01",
    "ss://YWVzLTI1Ni1nY206cHc@jp1.example.com:8388#\U0001F1EF\U0001F1F5 JP Tokyo 01",
    "trojan://pw@hk1.example.com:443#\U0001F1ED\U0001F1F0 HK HongKong 01",
    "vless://00000000-0000-0000-0000-000000000004@sg1.example.com:443?security=none#\U0001F1F8\U0001F1EC SG Singapore 01",
    "ss://YWVzLTI1Ni1nY206cHc@uk1.example.com:8388#\U0001F1EC\U0001F1E7 UK London 01",
    "trojan://pw@tw1.example.com:443#\U0001F1F9\U0001F1FC TW Taipei 01",
]
ENTRY_ITEMS = "|".join([NODES[2], NODES[1]])
EXIT_ITEMS = "|".join([NODES[0], NODES[4]])
LAN_SUFFIXES = {"lan", "local", "internal", "home.arpa"}
BUILTINS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}
PUBDNS_DOMAINS = [
    "dns.google", "cloudflare-dns.com", "dns.cloudflare.com",
    "one.one.one.one", "doh.pub", "dns.alidns.com", "dns.quad9.net",
    "quad9.net", "dns.adguard-dns.com", "dns.nextdns.io", "dns.sb",
    "dns.mullvad.net", "dns.opendns.com", "umbrella.com",
]
PUBDNS_IPS = [
    "1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32",
    "9.9.9.9/32", "149.112.112.112/32", "208.67.222.222/32",
    "208.67.220.220/32", "223.5.5.5/32", "223.6.6.6/32",
    "119.29.29.29/32", "114.114.114.114/32", "180.76.76.76/32",
    "168.95.1.1/32", "101.102.103.104/32", "94.140.14.14/32",
    "2606:4700:4700::1111/128", "2606:4700:4700::1001/128",
    "2001:4860:4860::8888/128", "2001:4860:4860::8844/128",
    "2620:fe::fe/128", "2620:fe::9/128", "2400:3200::1/128",
    "2400:3200:baba::1/128",
]

# Mihomo v1.19.35 field allowlists (config/config.go yaml tags).
K11935 = {
    None: {"port", "socks-port", "redir-port", "tproxy-port",
           "mixed-port", "ss-config", "vmess-config", "inbound-tfo",
           "inbound-mptcp", "authentication", "skip-auth-prefixes",
           "lan-allowed-ips", "lan-disallowed-ips", "allow-lan",
           "bind-address", "mode", "unified-delay", "log-level",
           "ipv6", "external-controller",
           "external-controller-routing-mark",
           "external-controller-pipe", "external-controller-unix",
           "external-controller-tls", "external-controller-cors",
           "external-ui", "external-ui-name",
           "external-doh-server", "secret", "interface-name",
           "routing-mark", "tunnels", "geo-auto-update",
           "geo-update-interval", "geodata-mode", "geodata-loader",
           "geosite-matcher", "tcp-concurrent", "find-process-mode",
           "global-client-fingerprint", "global-ua", "etag-support",
           "keep-alive-idle", "keep-alive-interval",
           "disable-keep-alive", "proxy-providers", "rule-providers",
           "proxies", "proxy-groups", "rules", "sub-rules",
           "listeners", "hosts", "dns", "ntp", "tun", "tuic-server",
           "iptables", "experimental", "profile", "geox-url",
           "sniffer", "tls", "clash-for-android"},
    "dns": {"enable", "prefer-h3", "ipv6", "ipv6-timeout", "use-hosts",
            "use-system-hosts", "respect-rules", "nameserver",
            "fallback", "fallback-filter", "fallback-lazy-query",
            "listen", "listen-routing-mark", "enhanced-mode",
            "fake-ip-range", "fake-ip-range6", "fake-ip-filter",
            "fake-ip-filter-mode", "fake-ip-disable-mapping",
            "fake-ip-ttl", "default-nameserver", "cache-algorithm",
            "cache-max-size", "nameserver-policy",
            "proxy-server-nameserver",
            "proxy-server-nameserver-policy", "direct-nameserver",
            "direct-nameserver-follow-policy"},
    "tun": {"enable", "device", "stack", "dns-mode", "dns-hijack",
            "auto-route", "auto-detect-interface", "mtu", "gso",
            "gso-max-size", "inet6-address", "iproute2-table-index",
            "iproute2-rule-index", "auto-redirect",
            "auto-redirect-input-mark", "auto-redirect-output-mark",
            "auto-redirect-iproute2-fallback-rule-index",
            "loopback-address", "strict-route", "route-address",
            "route-address-set", "route-exclude-address",
            "route-exclude-address-set", "include-interface",
            "exclude-interface", "include-uid", "include-uid-range",
            "exclude-uid", "exclude-uid-range", "exclude-src-port",
            "exclude-src-port-range", "exclude-dst-port",
            "exclude-dst-port-range", "include-android-user",
            "include-package", "exclude-package",
            "include-mac-address", "exclude-mac-address",
            "endpoint-independent-nat", "udp-timeout", "icmp-timeout",
            "disable-icmp-forwarding", "congestion-controller",
            "file-descriptor", "inet4-route-address",
            "inet6-route-address", "inet4-route-exclude-address",
            "inet6-route-exclude-address", "recvmsgx", "sendmsgx",
            "processors-per-channel"},
    "sniffer": {"enable", "override-destination", "sniffing",
                "force-domain", "skip-src-address", "skip-dst-address",
                "skip-domain", "port-whitelist", "force-dns-mapping",
                "parse-pure-ip", "sniff"},
    "profile": {"store-selected", "store-fake-ip"},
    "ntp": {"enable", "server", "port", "interval", "dialer-proxy",
            "write-to-system"},
    "experimental": {"fingerprints", "quic-go-disable-gso",
                     "quic-go-disable-ecn", "dialer-ip4p-convert"},
    "geox-url": {"geoip", "mmdb", "asn", "geosite"},
    "external-controller-cors": {"allow-origins",
                                 "allow-private-network"},
}


def _audit_k11935(cfg, label, failures):
    for section, allowed in K11935.items():
        obj = cfg if section is None else cfg.get(section)
        if obj is None:
            continue
        if not isinstance(obj, dict):
            failures.append(f"{label}: {section} is not a mapping")
            continue
        extra = set(obj) - allowed
        if extra:
            failures.append(
                f"{label}: fields outside Mihomo v1.19.35 "
                f"{section or 'top-level'}: {sorted(extra)}")


def check_skeleton(path):
    with open(path, encoding="utf-8") as f:
        sk = json.load(f)
    groups = sk.get("proxy-groups") or []
    missing = [g.get("name", "?") for g in groups
               if not g.get("empty-fallback")]
    if missing:
        return [f"{path}: groups missing empty-fallback: "
                + ", ".join(missing)]
    print(f"OK: all {len(groups)} groups in {path} carry empty-fallback")
    return []


def _is_private(net):
    try:
        return ipaddress.ip_network(net, strict=False).is_private
    except Exception:
        return False


def _gen(ls, kind):
    """Run one own-skeleton chain merge; returns (body, path)."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        if kind == "clash":
            body, _ = ls._merge_clash_impl(ENTRY_ITEMS, EXIT_ITEMS,
                                           origin="https://check.test")
        else:
            body, _ = ls._merge_singbox_impl(ENTRY_ITEMS, EXIT_ITEMS,
                                             origin="https://check.test")
    taken = ""
    for line in buf.getvalue().splitlines():
        if "path=" in line:
            taken = line.rsplit("path=", 1)[-1].strip()
    return body, taken


def _audit_clash(ls, sk, label, body, failures):
    import yaml
    _before = len(failures)
    cfg = yaml.safe_load(body)
    groups = cfg.get("proxy-groups") or []
    proxies = cfg.get("proxies") or []
    gnames = {g.get("name") for g in groups}
    pnames = {p.get("name") for p in proxies if isinstance(p, dict)}
    missing = [g.get("name") for g in groups
               if g.get("empty-fallback") != "REJECT"]
    if missing:
        failures.append(f"{label}: groups missing empty-fallback "
                        f"REJECT: {missing}")
    for g in groups:
        for m in g.get("proxies") or []:
            if m not in gnames and m not in pnames and m not in BUILTINS:
                failures.append(f"{label}: dangling group member "
                                f"{g.get('name')}->{m}")
    # Chain policy/function groups default to 默认代理 with
    # 链式落地 kept as a member (2026-12-30 alignment); the
    # 默认代理 group itself defaults to 链式落地.
    _pol = [g for g in groups if g.get("name") != "默认代理"
            and "默认代理" in (g.get("proxies") or [])
            and "链式落地" in (g.get("proxies") or [])]
    if len(_pol) < 20 or not all(
            g["proxies"][0] == "默认代理"
            and g.get("default-selected") == "默认代理"
            for g in _pol):
        failures.append(f"{label}: chain policy defaults != "
                        f"默认代理: {[(g.get('name'), g.get('default-selected')) for g in _pol]}")
    _dp = next((g for g in groups if g.get("name") == "默认代理"), {})
    if (_dp.get("proxies") or [None])[0] != "链式落地":
        failures.append(f"{label}: 默认代理 first != 链式落地")
    direct_rulesets, direct_domains = set(), set()
    for r in sk.get("rules") or []:
        parts = [p.strip() for p in str(r).split(",")]
        if parts[-1:] == ["直连"]:
            if parts[0] == "RULE-SET":
                direct_rulesets.add(parts[1])
            elif parts[0] in ("DOMAIN", "DOMAIN-SUFFIX"):
                direct_domains.add(parts[1])
    for r in cfg.get("rules") or []:
        parts = [p.strip() for p in str(r).split(",")]
        if parts[0] in ("AND", "OR", "NOT"):
            target = parts[-1]
        elif parts[0] == "MATCH":
            target = parts[1] if len(parts) > 1 else ""
        elif len(parts) >= 3:
            target = parts[2]
        else:
            continue
        if target not in gnames and target not in BUILTINS:
            failures.append(f"{label}: rule target does not exist: {r}")
        if target in ("DIRECT", "直连"):
            t = parts[0]
            v = parts[1] if len(parts) > 1 else ""
            ok = (
                (t == "RULE-SET" and v in direct_rulesets)
                or (t in ("IP-CIDR", "IP-CIDR6") and _is_private(v))
                or (t == "DOMAIN-SUFFIX"
                    and (v in LAN_SUFFIXES or v in direct_domains))
                or (t == "DOMAIN" and v in direct_domains)
                or (t == "GEOIP" and v.upper() in ("CN", "PRIVATE"))
            )
            if not ok:
                failures.append(f"{label}: direct rule outside the "
                                f"CN/private set: {r}")
    rules_blob = "\n".join(str(r) for r in cfg.get("rules") or [])
    for d in PUBDNS_DOMAINS:
        if d in rules_blob and "DIRECT" in rules_blob:
            for r in cfg.get("rules") or []:
                if d in str(r) and "DIRECT" in str(r):
                    failures.append(f"{label}: public-DNS domain "
                                    f"direct-routed: {r}")
    for c in PUBDNS_IPS:
        for r in cfg.get("rules") or []:
            if c.split("/")[0] in str(r) and "DIRECT" in str(r):
                failures.append(f"{label}: public-DNS IP "
                                f"direct-routed: {r}")

    def walk(v):
        if isinstance(v, str):
            if "#" in v:
                ref = v.rsplit("#", 1)[-1]
                if ref not in gnames and ref not in BUILTINS:
                    failures.append(f"{label}: DNS reference to "
                                    f"missing group: {v}")
        elif isinstance(v, list):
            for x in v:
                walk(x)
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)
    walk(cfg.get("dns") or {})
    # Part 3: DNS dual-stack posture on generated clash output.
    dns = cfg.get("dns") or {}
    domestic = ["https://223.5.5.5/dns-query#DIRECT",
                "https://1.12.12.12/dns-query#DIRECT",
                "https://[2400:3200::1]/dns-query#DIRECT",
                "https://[2402:4e00::]/dns-query#DIRECT"]
    proxy_srv = ["https://223.5.5.5/dns-query#DIRECT",
                 "https://doh.pub/dns-query#DIRECT",
                 "https://[2400:3200::1]/dns-query#DIRECT",
                 "https://[2402:4e00::]/dns-query#DIRECT"]
    foreign = ["https://cloudflare-dns.com/dns-query#默认代理",
               "https://dns.google/dns-query#默认代理",
               "https://[2606:4700:4700::1111]/dns-query#默认代理",
               "https://[2001:4860:4860::8888]/dns-query#默认代理"]
    if dns.get("ipv6") is not True or not dns.get("fake-ip-range6"):
        failures.append(f"{label}: clash dns not dual-stack "
                        f"(ipv6/fake-ip-range6): {dns.get('ipv6')}")
    for key, want in (("default-nameserver", domestic),
                      ("proxy-server-nameserver", proxy_srv),
                      ("nameserver", foreign),
                      ("direct-nameserver", domestic)):
        if dns.get(key) != want:
            failures.append(f"{label}: clash dns {key} != dual-stack "
                            f"spec: {dns.get(key)}")
    policy = dns.get("nameserver-policy") or {}
    cn_policy = policy.get("rule-set:cn") or policy.get("geosite:cn")
    if cn_policy != domestic:
        failures.append(f"{label}: clash dns CN policy != domestic "
                        f"dual-stack spec: {cn_policy}")
    if "fallback" in dns or dns.get("respect-rules") is not False:
        failures.append(f"{label}: clash dns fallback/respect-rules "
                        f"posture broken")
    # Part 4: v1.19.35 field allowlist + dns/top differential vs the
    # skeleton (byte-identical in the CF edition).
    _audit_k11935(cfg, label, failures)
    if dns.get("fake-ip-disable-mapping") is not False:
        failures.append(f"{label}: fake-ip-disable-mapping not "
                        f"pinned false: "
                        f"{dns.get('fake-ip-disable-mapping')}")
    if dns != (sk.get("dns") or {}):
        failures.append(f"{label}: generated dns != skeleton dns")
    if set(cfg) != set(sk):
        failures.append(f"{label}: top-level keys != skeleton: "
                        f"{sorted(set(cfg) ^ set(sk))}")

    for pname, pv in (cfg.get("rule-providers") or {}).items():
        px = (pv or {}).get("proxy")
        if px and px not in gnames and px not in BUILTINS:
            failures.append(f"{label}: rule-provider {pname} proxy "
                            f"reference missing group: {px}")
    if len(failures) == _before:
        print(f"OK: {label} generated config passes "
              f"({len(groups)} groups, {len(cfg.get('rules') or [])} rules)")


def _audit_singbox(sksb, label, body, failures):
    _before = len(failures)
    cfg = json.loads(body)
    if "🎯 全球直连" in body:
        failures.append(f"{label}: 🎯 全球直连 still referenced")
    obs = cfg.get("outbounds") or []
    tags = {o.get("tag") for o in obs}
    direct_rulesets, direct_domains = set(), set()
    for r in (sksb.get("route") or {}).get("rules") or []:
        if r.get("outbound") == "直连":
            direct_rulesets.update(r.get("rule_set") or [])
            direct_domains.update(r.get("domain") or [])
    for r in (cfg.get("route") or {}).get("rules") or []:
        ob = r.get("outbound")
        if ob and ob not in tags and ob != "REJECT":
            failures.append(f"{label}: rule outbound does not "
                            f"exist: {str(r)[:120]}")
        if ob in ("直连", "direct"):
            ok = (
                "clash_mode" in r
                or bool(r.get("ip_is_private"))
                or (set(r.get("rule_set") or [])
                    and set(r.get("rule_set") or []) <= direct_rulesets)
                or (set(r.get("domain") or [])
                    and set(r.get("domain") or []) <= direct_domains)
                or (set(r.get("domain_suffix") or [])
                    and set(r.get("domain_suffix") or []) <= LAN_SUFFIXES)
            )
            if not ok:
                failures.append(f"{label}: direct rule outside the "
                                f"CN/private set: {str(r)[:160]}")
    for o in obs:
        for m in o.get("outbounds") or []:
            if m not in tags:
                failures.append(f"{label}: group member does not "
                                f"exist: {o.get('tag')}->{m}")
        dt = o.get("detour")
        if dt and dt not in tags:
            failures.append(f"{label}: detour does not exist: "
                            f"{o.get('tag')}->{dt}")
    # Every selector carries an explicit default naming a member
    # (2026-12-26: implicit first-member defaults let clients
    # fall back to REJECT / 默认代理 on 直连 / 远控工具).
    _want = {"直连": "direct", "远控工具": "直连",
             "AdBlock": "REJECT", "漏网之鱼": "默认代理"}
    for o in obs:
        if o.get("type") != "selector":
            continue
        if not o.get("default") or \
                o["default"] not in (o.get("outbounds") or []):
            failures.append(f"{label}: selector default missing "
                            f"or not a member: {o.get('tag')} "
                            f"default={o.get('default')}")
        if o.get("tag") in _want and \
                o.get("default") != _want[o["tag"]]:
            failures.append(f"{label}: {o['tag']} default != "
                            f"{_want[o['tag']]}: {o.get('default')}")
    _pol = [o for o in obs if o.get("tag") != "默认代理"
            and "默认代理" in (o.get("outbounds") or [])
            and "链式落地" in (o.get("outbounds") or [])]
    if len(_pol) < 19 or not all(
            o["outbounds"][0] == "默认代理"
            and o.get("default") == "默认代理" for o in _pol):
        failures.append(f"{label}: chain policy defaults != "
                        f"默认代理: {[(o.get('tag'), o.get('default')) for o in _pol]}")
    _dp = next((o for o in obs if o.get("tag") == "默认代理"), {})
    if _dp.get("default") != "链式落地":
        failures.append(f"{label}: 默认代理 default != 链式落地")
    _direct = next((o for o in obs if o.get("tag") == "直连"), {})
    if (_direct.get("outbounds") or [None])[0] != "direct" or \
            "REJECT" not in (_direct.get("outbounds") or []):
        failures.append(f"{label}: 直连 members not "
                        f"[direct..., REJECT]: "
                        f"{_direct.get('outbounds')}")
    endpoint_tags = {o.get("tag")
                     for o in cfg.get("endpoints") or []}
    for s in (cfg.get("dns") or {}).get("servers") or []:
        dt = s.get("detour")
        if dt and dt not in tags and dt not in endpoint_tags \
                and dt != "direct":
            failures.append(f"{label}: dns server detour does not "
                            f"exist: {s.get('tag')}->{dt}")
    # Part 3: DNS dual-stack posture on generated sing-box output.
    dns = cfg.get("dns") or {}
    servers = {x.get("tag"): x for x in dns.get("servers") or []
               if isinstance(x, dict)}
    if dns.get("strategy") != "prefer_ipv4":
        failures.append(f"{label}: sing-box dns strategy != "
                        f"prefer_ipv4: {dns.get('strategy')}")
    fake = servers.get("dns-fakeip") or {}
    if fake.get("inet6_range") != "fc00::/18" or \
            fake.get("inet4_range") != "198.18.0.0/15":
        failures.append(f"{label}: sing-box fakeip ranges not "
                        f"dual-stack: {fake}")
    cn6 = servers.get("dns-cn6") or {}
    if (cn6.get("type"), cn6.get("server"), cn6.get("detour")) != \
            ("udp", "2400:3200::1", "direct"):
        failures.append(f"{label}: dns-cn6 wrong: {cn6}")
    if "dns-remote6" in servers:
        failures.append(f"{label}: unreferenced dns-remote6 "
                        f"server still emitted")
    if any(r.get("ip_version") == 6 and r.get("action") == "reject"
           for r in (cfg.get("route") or {}).get("rules") or []):
        failures.append(f"{label}: ip_version:6 reject rule "
                        f"still emitted")
    for r in dns.get("rules") or []:
        if r.get("server") and r["server"] not in servers:
            failures.append(f"{label}: dns rule server does not "
                            f"exist: {r['server']}")
    if dns.get("final") and dns["final"] not in servers:
        failures.append(f"{label}: dns final does not exist: "
                        f"{dns['final']}")
    for o in obs + (cfg.get("endpoints") or []):
        dr = o.get("domain_resolver")
        dr = dr.get("server") if isinstance(dr, dict) else dr
        if dr and dr not in servers:
            failures.append(f"{label}: domain_resolver does not "
                            f"exist: {o.get('tag')}->{dr}")
    drules = dns.get("rules") or []
    idx_cn6 = next((i for i, r in enumerate(drules)
                    if r.get("server") == "dns-cn6"
                    and r.get("query_type") == ["AAAA"]), -1)
    idx_cn = next((i for i, r in enumerate(drules)
                   if r.get("server") == "dns-cn"
                   and r.get("rule_set") == ["geosite-cn",
                                             "geosite-geolocation-cn"]),
                  -1)
    if idx_cn6 < 0 or idx_cn <= idx_cn6:
        failures.append(f"{label}: CN AAAA dns rule missing/out of "
                        f"order (cn6={idx_cn6} cn={idx_cn})")
    if dns.get("final") != "dns-remote":
        failures.append(f"{label}: sing-box dns final != dns-remote")
    if not any(r.get("action") == "reject"
               and r.get("query_type") == ["HTTPS", "SVCB"]
               for r in drules):
        failures.append(f"{label}: HTTPS/SVCB dns reject missing")

    if len(failures) == _before:
        print(f"OK: {label} generated config passes "
              f"({len(obs)} outbounds, "
              f"{len((cfg.get('route') or {}).get('rules') or [])} rules)")


def check_kernel11935(ls, failures):
    import yaml
    yaml_in = (
        "proxies:\n"
        "  - {name: sn-yaml, type: snell, server: sn.example.com, "
        "port: 443, psk: p, version: 6, userkey: client-1}\n"
        "  - {name: gost-yaml, type: gost-relay, "
        "server: relay.example.com, port: 443, udp: true, tls: true, "
        "mux: true, ws: true, ws-opts: {path: /ws, headers: "
        "{Host: relay.example.com}}}\n"
        "  - {name: ss-yaml, type: ss, server: ss.example.com, "
        "port: 8388, cipher: aes-256-gcm, password: p}\n")
    json_in = json.dumps({"proxies": [
        {"name": "sn-json", "type": "snell", "server": "sn.example.com",
         "port": 443, "psk": "p", "version": 6, "userkey": "client-1"},
        {"name": "gost-json", "type": "gost-relay",
         "server": "relay.example.com", "port": 443, "ws": True,
         "ws-opts": {"path": "/ws",
                     "headers": {"Host": "relay.example.com"}}}]})
    uri_in = ("snell://p@sn.example.com:443?version=6"
              "&userkey=client-1#sn-uri|"
              "relay+mwss://u:p@relay.example.com:443?path=/ws"
              "&host=relay.example.com#gost-uri")
    for label, items in (("yaml", yaml_in), ("json", json_in),
                         ("uri", uri_in)):
        body, _ = ls.build_config("clash", items,
                                  origin="https://check.test")
        cfg = yaml.safe_load(body)
        by_type = {p.get("type"): p for p in cfg.get("proxies") or []
                   if isinstance(p, dict)}
        sn = by_type.get("snell") or {}
        if sn.get("userkey") != "client-1":
            failures.append(f"k11935/{label}: snell userkey lost: {sn}")
        go = by_type.get("gost-relay") or {}
        if go.get("ws") is not True or \
                (go.get("ws-opts") or {}).get("path") != "/ws" or \
                ((go.get("ws-opts") or {}).get("headers") or {}
                 ).get("Host") != "relay.example.com":
            failures.append(f"k11935/{label}: gost-relay ws/ws-opts "
                            f"lost: {go}")
        if label == "yaml" and go.get("mux") is not True:
            failures.append(f"k11935/yaml: gost-relay mux lost: {go}")
    # xhttp window: URI extra + YAML, native-xhttp opt-in path.
    xh_uri = ("vless://00000000-0000-0000-0000-000000000000"
              "@x.example.com:443?security=tls&type=xhttp&path=/xh"
              "&host=x.example.com&extra="
              + json.dumps({"maxReceiveBufferPerStream": 8388608,
                            "downloadSettings": {
                                "maxReceiveBufferPerStream": 0}}))
    xh_yaml = (
        "proxies:\n  - name: xh-yaml\n    type: vless\n"
        "    server: x.example.com\n    port: 443\n"
        "    uuid: 00000000-0000-0000-0000-000000000000\n"
        "    tls: true\n    network: xhttp\n"
        "    xhttp-opts: {path: /xh, host: x.example.com, "
        "max-receive-buffer-per-stream: 8388608, "
        "download-settings: {max-receive-buffer-per-stream: 0}}\n")
    saved = os.environ.get("XHTTP_NATIVE")
    os.environ["XHTTP_NATIVE"] = "1"
    try:
        for label, items in (("uri", xh_uri), ("yaml", xh_yaml)):
            body, _ = ls.build_config("clash", items,
                                      origin="https://check.test")
            cfg = yaml.safe_load(body)
            node = next((p for p in cfg.get("proxies") or []
                         if isinstance(p, dict)
                         and p.get("type") == "vless"), {})
            xh = node.get("xhttp-opts") or {}
            if node.get("network") != "xhttp" or \
                    xh.get("max-receive-buffer-per-stream") != 8388608 or \
                    (xh.get("download-settings") or {}).get(
                        "max-receive-buffer-per-stream") != 0:
                failures.append(f"k11935/xhttp-{label}: window lost: "
                                f"{node}")
    finally:
        if saved is None:
            os.environ.pop("XHTTP_NATIVE", None)
        else:
            os.environ["XHTTP_NATIVE"] = saved
    # sing-box: no snell/gost-relay equivalent — drop, don't crash.
    body, _ = ls.build_config("singbox", yaml_in,
                              origin="https://check.test")
    types = {o.get("type") for o in json.loads(body)["outbounds"]}
    if "snell" in types or "gost-relay" in types or \
            "shadowsocks" not in types:
        failures.append(f"k11935/singbox: unsupported nodes not "
                        f"dropped cleanly: {sorted(t for t in types if t)}")
    # The msftncsi spelling is the corrected one in the skeleton;
    # no external-ui-url / third-party icon host may reappear.
    text = open(os.path.join(HERE, "skeleton_clash.json"),
                encoding="utf-8").read()
    if "msftnsci" in text:
        failures.append("k11935: skeleton carries the msftnsci typo")
    if "msftncsi" not in text:
        failures.append("k11935: skeleton lost +.msftncsi.com")
    for bad in ("external-ui-url", "zashboard", "fastly.jsdelivr.net"):
        if bad in text:
            failures.append(f"k11935: skeleton carries {bad}")
    if not failures:
        print("OK: Mihomo v1.19.35 node/DNS alignment checks pass")



def check_region_and_mirror(ls):
    """D1/D5/D6 + icon mirror + .srs magic + fail-closed guards."""
    import yaml
    failures = []
    cases = [
        ("\U0001F1ED\U0001F1F0 香港 SS 01", ["香港"]),
        ("香港SS01", ["香港"]),
        ("SS 香港 01", ["香港"]),
        ("\U0001F1FA\U0001F1F8 美国 CF优选 01", ["美国"]),
        ("美国 CF 01", ["美国"]),
        ("CF 美国 01", ["美国"]),
        ("南苏丹 SS 01", ["南苏丹"]),
        ("中非共和国 CF 01", ["中非共和国"]),
        ("\U0001F1ED\U0001F1F0 香港 \U0001F1FA\U0001F1F8 美国 01",
         ["香港", "美国"]),
    ]
    for name, want in cases:
        geo, _x = ls._matched_regions(name)
        got = [ls.REGION_DEFS[i][0] for i in geo]
        if got != want:
            failures.append(f"region: {name!r} -> {got}, want {want}")
    items = "|".join([
        "ss://YWVzLTI1Ni1nY206cHc@hk.example.com:8388#"
        "\U0001F1ED\U0001F1F0 香港 SS 01",
        "ss://YWVzLTI1Ni1nY206cHc@us.example.com:8388#"
        "\U0001F1FA\U0001F1F8 美国 CF优选 01",
    ])
    body, _ = ls.build_config("clash", items,
                              origin="https://check.test")
    cfg = yaml.safe_load(body)
    groups = {g.get("name"): g for g in cfg.get("proxy-groups") or []}
    for want in ("香港", "美国", "香港-自动选择", "香港-负载均衡",
                 "美国-自动选择", "美国-负载均衡"):
        if want not in groups:
            failures.append(f"region/plain-clash: missing group {want}")
    for bad in ("南苏丹", "中非共和国"):
        if bad in groups:
            failures.append(f"region/plain-clash: false group {bad}")
    _ga = groups.get("自动选择") or {}
    if _ga.get("tolerance") != 200 or _ga.get("interval") != 600 \
            or _ga.get("lazy") is not True:
        failures.append(
            f"region/plain-clash: 自动选择 tolerance/interval/lazy "
            f"{_ga.get('tolerance')}/{_ga.get('interval')}/"
            f"{_ga.get('lazy')} != 200/600/True")
    for name, g in groups.items():
        if str(name).endswith(("-自动选择", "-负载均衡")):
            if g.get("tolerance") != 200:
                failures.append(
                    f"region/plain-clash: {name} tolerance "
                    f"{g.get('tolerance')} != 200")
            if not str(g.get("icon") or "").startswith(
                    "https://check.test/rules/icons/"):
                failures.append(
                    f"region/plain-clash: {name} icon not own-origin: "
                    f"{g.get('icon')}")
    for name in ("香港", "美国"):
        g = groups.get(name) or {}
        if not str(g.get("icon") or "").startswith(
                "https://check.test/rules/icons/"):
            failures.append(
                f"region/plain-clash: {name} select icon not "
                f"own-origin: {g.get('icon')}")
    for bad in ("external-ui-url", "zashboard", "fastly.jsdelivr.net",
                "__PUBLIC_ORIGIN__"):
        if bad in body:
            failures.append(f"region/plain-clash: body carries {bad}")
    body, _ = ls.build_config("singbox", items,
                              origin="https://check.test")
    cfg = json.loads(body)
    tags = {o.get("tag"): o for o in cfg.get("outbounds") or []}
    for want in ("香港", "美国"):
        if want not in tags:
            failures.append(f"region/plain-singbox: missing {want}")
    for bad in ("南苏丹", "中非共和国"):
        if bad in tags:
            failures.append(f"region/plain-singbox: false group {bad}")
    _gs = tags.get("自动选择") or {}
    if _gs.get("tolerance") != 200 or _gs.get("interval") != "10m":
        failures.append(
            f"region/plain-singbox: 自动选择 tolerance/interval "
            f"{_gs.get('tolerance')}/{_gs.get('interval')} != 200/10m")
    for o in cfg.get("outbounds") or []:
        if str(o.get("tag") or "").endswith("-自动选择"):
            if o.get("tolerance") != 200:
                failures.append(
                    f"region/plain-singbox: {o.get('tag')} tolerance "
                    f"{o.get('tolerance')} != 200")
        if o.get("type") == "shadowsocks":
            if o.get("tcp_keep_alive") != "60s" or \
                    o.get("tcp_keep_alive_interval") != "60s":
                failures.append(
                    f"plain-singbox: {o.get('tag')} tcp_keep_alive "
                    f"missing: {o.get('tcp_keep_alive')}/"
                    f"{o.get('tcp_keep_alive_interval')}")
    # Icon mirror manifest: 82 rule files + 31 icons.
    with open(os.path.join(HERE, "rules_manifest.json"),
              encoding="utf-8") as f:
        manifest = json.load(f)
    icons = [e for e in manifest if e["dst"].startswith("icons/")]
    if len(manifest) != 113 or len(icons) != 31:
        failures.append(
            f"mirror: manifest {len(manifest)} entries / "
            f"{len(icons)} icons, want 113 / 31")
    dsts = {e["dst"] for e in manifest}
    with open(os.path.join(HERE, "skeleton_clash.json"),
              encoding="utf-8") as f:
        sk = json.load(f)
    for g in sk.get("proxy-groups") or []:
        icon = str(g.get("icon") or "")
        if not icon:
            failures.append(f"mirror: skeleton group {g.get('name')} "
                            "has no icon")
            continue
        rel = icon.replace("__PUBLIC_ORIGIN__/rules/", "")
        if rel not in dsts:
            failures.append(f"mirror: skeleton icon {rel} "
                            "not in manifest")
    by_name = {g.get("name"): str(g.get("icon") or "")
               for g in sk.get("proxy-groups") or []}
    if by_name.get("Claude") != \
            "__PUBLIC_ORIGIN__/rules/icons/Claude.svg":
        failures.append(f"mirror: Claude icon {by_name.get('Claude')} "
                        "is not Claude.svg")
    if by_name.get("GitHub") != \
            "__PUBLIC_ORIGIN__/rules/icons/GitHub.svg":
        failures.append(f"mirror: GitHub icon {by_name.get('GitHub')} "
                        "is not GitHub.svg")
    for name in ("Auto.svg", "WorldMap.svg", "Available.svg",
                 "Airport.svg", "Server.svg", "Claude.svg",
                 "GitHub.svg"):
        if "icons/" + name not in dsts:
            failures.append(f"mirror: icons/{name} not in manifest")
    # refresh_rules validation: .srs magic at any size, .svg shape.
    import refresh_rules as rr
    checks = [
        (("singbox/x.srs", b"SRS" + b"\x00" * 20), True),
        (("singbox/x.srs", b"SRS" + b"\x00" * 200), True),
        (("singbox/x.srs", b"NOPE" + b"\x00" * 200), False),
        (("singbox/x.srs", b"SRS" + b"\x00" * 5), False),
        (("icons/x.svg", b"<svg xmlns='x'>" + b" " * 80), True),
        (("icons/x.svg", b"<?xml version='1.0'?><html>" + b" " * 80),
         False),
        (("icons/x.svg", b"<html>err</html>" + b" " * 80), False),
    ]
    for (dst, data), want in checks:
        if rr._valid(dst, data) is not want:
            failures.append(f"refresh: _valid({dst}, {len(data)}B) "
                            f"!= {want}")
    # Fail-closed: skeleton unavailable -> clear error, no output.
    saved = ls._skeleton
    def _boom(name):
        raise ValueError(f"骨架构建失败：{name} 不可用（check）")
    ls._skeleton = _boom
    try:
        for kind, fn in (("clash", ls._merge_clash_impl),
                         ("singbox", ls._merge_singbox_impl)):
            try:
                fn(ENTRY_ITEMS, EXIT_ITEMS,
                   origin="https://check.test")
                failures.append(
                    f"fail-closed/{kind}: skeleton failure produced "
                    "output instead of raising")
            except ValueError as e:
                if "骨架构建失败" not in str(e):
                    failures.append(
                        f"fail-closed/{kind}: unclear error {e!r}")
    finally:
        ls._skeleton = saved
    if not failures:
        print("OK: region/icon/tolerance/tcp_keep_alive/.srs/"
              "fail-closed checks pass")
    return failures


def check_single_node_shapes(ls, failures):
    """Single-node shape defects (2026-12-19 audit), mirrored with
    the CF smoke block: TUIC link password, bare sing-box outbound
    (JSON / array / YAML), indented YAML paste, reserved group name
    as node name, socks5 sing-box emit, lowercase ws-opts host."""
    import base64
    import yaml
    uuid = "11111111-1111-1111-1111-111111111111"

    def clash_of(items):
        body, _ = ls.build_config("clash", items,
                                  origin="https://check.test")
        cfg = yaml.safe_load(body)
        return {x.get("name"): x for x in cfg.get("proxies") or []
                if isinstance(x, dict) and x.get("name")}

    def sb_of(items):
        body, _ = ls.build_config("singbox", items,
                                  origin="https://check.test")
        cfg = json.loads(body)
        return {x.get("tag"): x for x in cfg.get("outbounds") or []
                if isinstance(x, dict) and x.get("tag")}

    def expect(label, cond, extra=""):
        if not cond:
            failures.append(f"single/{label}: {extra}")


    # ss2022 (SIP022): plain method:password userinfo, password kept.
    _k16 = "AAECAwQFBgcICQoLDA0ODw=="
    _k32 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    for _cipher, _key, _name in (
            ("2022-blake3-aes-128-gcm", _k16, "SS2022A"),
            ("2022-blake3-aes-256-gcm", _k32, "SS2022B"),
            ("2022-blake3-chacha20-poly1305", _k32, "SS2022C"),
            ("aes-256-gcm", "plainpw", "SSPlain")):
        import urllib.parse as _up
        _link = (f"ss://{_cipher}:{_up.quote(_key, safe='')}"
                 f"@a.example.com:8388#{_name}")
        _node = clash_of(_link).get(_name) or {}
        expect(f"ss2022-clash-{_name}",
               _node.get("cipher") == _cipher
               and _node.get("password") == _key, str(_node))
        _ob = sb_of(_link).get(_name) or {}
        expect(f"ss2022-singbox-{_name}",
               _ob.get("method") == _cipher
               and _ob.get("password") == _key, str(_ob))

    # 1. TUIC share link password.
    tuic = (f"tuic://{uuid}:tuicpw@tuic.example.com:443"
            "?sni=tuic.example.com#TuicNode")
    node = clash_of(tuic).get("TuicNode") or {}
    expect("tuic clash password",
           node.get("uuid") == uuid
           and node.get("password") == "tuicpw", node)
    ob = sb_of(tuic).get("TuicNode") or {}
    expect("tuic singbox password",
           ob.get("password") == "tuicpw", ob)
    body, _ = ls._plain_convert("v2ray", tuic)
    v2 = base64.b64decode(body).decode("utf-8", "replace")
    expect("tuic v2ray round-trip",
           f"tuic://{uuid}:tuicpw@" in v2, v2.strip())

    # 2. Bare sing-box outbound: JSON, array, YAML.
    sb_single = json.dumps({
        "type": "vless", "tag": "SbSingle",
        "server": "sb.example.com", "server_port": 443,
        "uuid": uuid,
        "tls": {"enabled": True, "server_name": "sb.example.com"},
        "transport": {"type": "ws", "path": "/ws",
                      "headers": {"host": "ws.example.com"}}})
    node = clash_of(sb_single).get("SbSingle") or {}
    expect("sb json outbound clash node",
           node.get("port") == 443
           and node.get("network") == "ws"
           and node.get("tls") is True
           and "tag" not in node and "server_port" not in node
           and "transport" not in node, node)
    headers = (node.get("ws-opts") or {}).get("headers") or {}
    expect("sb json ws host folded",
           headers.get("Host") == "ws.example.com"
           and "host" not in headers, headers)
    sb_arr = json.dumps([{
        "type": "shadowsocks", "tag": "SbArr",
        "server": "arr.example.com", "server_port": 8388,
        "method": "aes-256-gcm", "password": "pw"}])
    node = clash_of(sb_arr).get("SbArr") or {}
    expect("sb json array clash ss node",
           node.get("type") == "ss" and node.get("port") == 8388
           and node.get("cipher") == "aes-256-gcm"
           and node.get("password") == "pw", node)
    sb_yaml = "\n".join([
        "type: vless", "tag: SbYaml", "server: sby.example.com",
        "server_port: 443", f"uuid: {uuid}",
        "tls:", "  enabled: true",
        "  server_name: sby.example.com",
        "transport:", "  type: ws", "  path: /ws",
        "  headers:", "    host: wsy.example.com"])
    node = clash_of(sb_yaml).get("SbYaml") or {}
    headers = (node.get("ws-opts") or {}).get("headers") or {}
    expect("sb yaml outbound clash node",
           node.get("port") == 443
           and node.get("network") == "ws"
           and headers.get("Host") == "wsy.example.com"
           and "server_port" not in node, node)

    # 3. Indented YAML paste.
    indented_list = "\n".join([
        "  - name: IndentA", "    type: vless",
        "    server: a.example.com", "    port: 443",
        f"    uuid: {uuid}",
        "  - name: IndentB", "    type: ss",
        "    server: b.example.com", "    port: 8388",
        "    cipher: aes-256-gcm", "    password: pw"])
    got = clash_of(indented_list)
    expect("indented yaml list",
           (got.get("IndentA") or {}).get("type") == "vless"
           and (got.get("IndentB") or {}).get("type") == "ss"
           and (got.get("IndentB") or {}).get("port") == 8388,
           sorted(got))
    indented_single = "\n".join([
        "  - name: IndentSingle", "    type: vless",
        "    server: c.example.com", "    port: 443",
        f"    uuid: {uuid}"])
    got = clash_of(indented_single)
    expect("indented yaml single item",
           (got.get("IndentSingle") or {}).get("server")
           == "c.example.com", sorted(got))
    indented_map = "\n".join([
        "  name: IndentMap", "  type: vless",
        "  server: d.example.com", "  port: 443",
        f"  uuid: {uuid}"])
    got = clash_of(indented_map)
    expect("indented yaml single mapping",
           (got.get("IndentMap") or {}).get("server")
           == "d.example.com", sorted(got))

    # 4. Reserved group names as node names.
    reserved = "\n".join([
        "proxies:",
        f"  - {{name: 自动选择, type: vless, "
        f"server: r1.example.com, port: 443, uuid: {uuid}}}",
        f"  - {{name: 默认代理, type: vless, "
        f"server: r2.example.com, port: 443, uuid: {uuid}}}",
        f"  - {{name: GLOBAL, type: vless, "
        f"server: r3.example.com, port: 443, uuid: {uuid}}}"])
    got = clash_of(reserved)
    expect("reserved names clash",
           all(k in got for k in
               ("节点-自动选择", "节点-默认代理", "节点-GLOBAL")),
           sorted(got))
    got = sb_of(reserved)
    expect("reserved names singbox",
           all(k in got for k in
               ("节点-自动选择", "节点-默认代理", "节点-GLOBAL")),
           sorted(got))

    # 5. socks5 sing-box emit; ssr explicit error.
    socks = "\n".join([
        "name: SocksNode", "type: socks5",
        "server: socks.example.com", "port: 1080",
        "username: su", "password: sp"])
    ob = sb_of(socks).get("SocksNode") or {}
    expect("socks5 singbox outbound",
           ob.get("type") == "socks"
           and ob.get("version") == "5"
           and ob.get("server_port") == 1080
           and ob.get("username") == "su"
           and ob.get("password") == "sp", ob)
    ssr = "\n".join([
        "name: SsrNode", "type: ssr", "server: ssr.example.com",
        "port: 8388", "cipher: aes-256-gcm", "password: pw",
        "protocol: origin", "obfs: plain"])
    try:
        ls.build_config("singbox", ssr,
                        origin="https://check.test")
        expect("ssr singbox explicit error", False,
               "no error raised")
    except ValueError as e:
        expect("ssr singbox explicit error",
               "没有可用节点" in str(e), e)

    # 6. Lowercase ws-opts host, YAML and JSON entrances.
    ws_yaml = "\n".join([
        "name: WsYaml", "type: vless", "server: w.example.com",
        "port: 443", f"uuid: {uuid}", "network: ws",
        "ws-opts:", "  path: /ws", "  headers:",
        "    host: wshost.example.com"])
    node = clash_of(ws_yaml).get("WsYaml") or {}
    headers = (node.get("ws-opts") or {}).get("headers") or {}
    expect("ws yaml host folded",
           headers.get("Host") == "wshost.example.com"
           and "host" not in headers, headers)
    ob = sb_of(ws_yaml).get("WsYaml") or {}
    expect("ws yaml singbox transport Host",
           ((ob.get("transport") or {}).get("headers") or {})
           .get("Host") == "wshost.example.com", ob)
    ws_json = json.dumps({
        "name": "WsJson", "type": "vless",
        "server": "wj.example.com", "port": 443, "uuid": uuid,
        "network": "ws",
        "ws-opts": {"path": "/ws",
                    "headers": {"host": "wjhost.example.com"}}})
    node = clash_of(ws_json).get("WsJson") or {}
    headers = (node.get("ws-opts") or {}).get("headers") or {}
    expect("ws json host folded",
           headers.get("Host") == "wjhost.example.com"
           and "host" not in headers, headers)
    if not failures:
        print("OK: single-node shape checks pass")


def check_paths():
    sys.path.insert(0, HERE)
    os.chdir(HERE)
    import landing_server as ls
    with open(os.path.join(HERE, "skeleton_clash.json"),
              encoding="utf-8") as f:
        sk = json.load(f)
    with open(os.path.join(HERE, "skeleton_singbox.json"),
              encoding="utf-8") as f:
        sksb = json.load(f)
    failures = []
    body, taken = _gen(ls, "clash")
    if taken != "own":
        failures.append(f"clash/own: path not taken (got '{taken or '?'}')")
    else:
        _audit_clash(ls, sk, "clash/own", body, failures)
    check_kernel11935(ls, failures)
    body, taken = _gen(ls, "singbox")
    if taken != "own":
        failures.append(
            f"singbox/own: path not taken (got '{taken or '?'}')")
    else:
        _audit_singbox(sksb, "singbox/own", body, failures)
    failures += check_region_and_mirror(ls)
    check_single_node_shapes(ls, failures)
    return failures


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    skeleton_only = "--skeleton-only" in sys.argv
    path = args[0] if args else os.path.join(HERE, "skeleton_clash.json")
    failures = check_skeleton(path)
    if not skeleton_only:
        failures += check_paths()
    if failures:
        print("FAIL:")
        for f in failures:
            print(" -", f)
        return 1
    print("OK: all converter guard checks pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
