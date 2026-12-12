#!/usr/bin/env python3
"""Fail-closed guard for the converter's generated configs.

Part 1 (T569): every proxy-group in skeleton_clash.json must carry an
explicit "empty-fallback". The Mihomo core defaults a missing
empty-fallback to COMPATIBLE, which is a direct connection: a group
whose member list empties at runtime silently turns its traffic into
a direct leak. Every group is expected to pin
"empty-fallback": "REJECT" so it fails closed instead.

Part 2 (T575): the same invariant audited on GENERATED output for
every chain path of landing_server — own, scripted and manual for
clash; own, overlay and fallback for sing-box. The T573 audit found
the T569 hole alive on the backup paths (scripted/manual tier groups
without empty-fallback, a prepended public-DNS direct-rule pack on
the manual path, dangling references), because the standing check
only ever looked at the skeleton file. This part force-triggers each
backup path and asserts, per generated config:
  - every proxy-group carries empty-fallback: REJECT (clash);
  - every group member, rule target, DNS "#group" reference and
    rule-provider proxy reference resolves to something that exists;
  - DIRECT-bound rules stay inside the sanctioned set (the
    skeleton's own CN/private direct rules, private CIDRs, LAN
    suffixes) — in particular no public-DNS endpoint (PUBDNS_DOMAINS
    / PUBDNS_IPS) is ever direct-routed;
  - sing-box: the config parses, every referenced outbound exists,
    and direct-bound rules stay in the same sanctioned classes.

Part 3: DNS dual-stack (IPv4+IPv6) on the same generated outputs —
clash domestic resolvers carry IPv6 endpoints tagged #DIRECT and
overseas resolvers IPv6 endpoints tagged with the main selector;
sing-box runs prefer_ipv4 with a fake-ip inet6 range and dedicated
dns-cn6 / dns-remote6 servers (CN AAAA rule ahead of the CN rule).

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


def _gen(ls, kind, force):
    """Run one merge with the given upstream functions stubbed out;
    returns (body, path_actually_taken)."""
    saved = {}
    for name in force:
        saved[name] = getattr(ls, name)
        setattr(ls, name, lambda *a, **k: None)
    try:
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
    finally:
        for name, fn in saved.items():
            setattr(ls, name, fn)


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
    for d in ls.PUBDNS_DOMAINS:
        if d in rules_blob and "DIRECT" in rules_blob:
            for r in cfg.get("rules") or []:
                if d in str(r) and "DIRECT" in str(r):
                    failures.append(f"{label}: public-DNS domain "
                                    f"direct-routed: {r}")
    for c in ls.PUBDNS_IPS:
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
    for s in (cfg.get("dns") or {}).get("servers") or []:
        dt = s.get("detour")
        if dt and dt not in tags and dt != "direct":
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
    rm6 = servers.get("dns-remote6") or {}
    if (rm6.get("type"), rm6.get("server"), rm6.get("detour")) != \
            ("tcp", "2606:4700:4700::1111", "默认代理"):
        failures.append(f"{label}: dns-remote6 wrong: {rm6}")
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
    clash_cases = [
        ("clash/own", []),
        ("clash/scripted", ["_own_clash_chain"]),
        ("clash/manual", ["_own_clash_chain", "_clashbase_chain"]),
    ]
    for label, force in clash_cases:
        body, taken = _gen(ls, "clash", force)
        # The manual tail prints no path= line; reaching it is proven
        # by the absence of the own/scripted markers.
        want = {"own": "own", "scripted": "scripted",
                "manual": ""}[label.split("/", 1)[1]]
        if taken != want:
            failures.append(f"{label}: forced path not taken "
                            f"(got '{taken or '?'}') — the guard "
                            f"environment must be able to run it")
            continue
        _audit_clash(ls, sk, label, body, failures)
    sb_cases = [
        ("singbox/own", []),
        ("singbox/overlay", ["_own_singbox_chain"]),
        ("singbox/fallback", ["_own_singbox_chain", "_overlay_chain"]),
    ]
    for label, force in sb_cases:
        body, taken = _gen(ls, "singbox", force)
        want = {"own": "own", "overlay": "scripted",
                "fallback": "fallback"}[label.split("/", 1)[1]]
        if taken != want:
            failures.append(f"{label}: forced path not taken "
                            f"(got '{taken or '?'}')")
            continue
        _audit_singbox(sksb, label, body, failures)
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
