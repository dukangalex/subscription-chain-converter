<p align="center"><img src="logo.svg" width="96" alt="Subscription Converter logo"></p>

# Self-Hosted Subscription Converter with Chain Proxy — Implementation Spec（歧舌）

[中文说明](#chinese-edition) · [English](#self-hosted-subscription-converter-with-chain-proxy--implementation-spec)

> **Abstract:** A fully self-hosted subscription conversion backend for
> Mihomo (Clash) and sing-box clients. It ingests node lists and subscription
> URLs in four source formats, generates chained-proxy configurations
> (entry hop → exit hop), serves them through opaque short links, and mirrors
> the official rule files (MetaCubeX for Mihomo, SagerNet for sing-box) on the
> same host with scheduled refreshes. No user data ever leaves the operator's
> own server: original subscription URLs are stored only in a server-side
> mapping file, never embedded in generated links, never written to logs.
> This document is an implementation-ready specification: architecture,
> algorithms, parameters, deployment, verification and operations.
> Generated Mihomo configurations are aligned with **Mihomo v1.19.35**:
> every emitted field exists in that kernel's config schema,
> `dns.fake-ip-disable-mapping` is pinned to `false` (preserving the
> IP-to-host mapping cache), and the v1.19.35 node fields — snell
> `userkey`, gost-relay `ws`/`ws-opts`, vless xhttp
> `max-receive-buffer-per-stream` — survive conversion.

> **Implementations:** This repository contains the VPS implementation
> (`deploy/`). The Cloudflare Workers edition is a separate repository,
> [subscription-chain-converter-cf](https://github.com/dukangalex/subscription-chain-converter-cf):
> the conversion core matches this specification, and its deployment and page
> form follow the shape of sublink-worker (the Worker project at the repo
> root, a one-click deploy button, and a quick-start guide).

All domains, ports and paths in this document are examples
(`sub.example.com` and the like); replace them with your own when deploying.

## 1. Goals and design principles

1. **Self-hosted, data stays home:** conversion runs on your own server.
   Original subscription addresses (including tokens) are kept only on the
   server, and never pass through any third-party conversion service.
2. **Chain proxy is a first-class citizen:** entry-hop × exit-hop combined
   subscriptions are as important as plain conversion, and the generated
   configurations work out of the box.
3. **Official rule sources only, maintained in-house:** rule files come only
   from the official repositories (MetaCubeX for Mihomo, SagerNet for
   sing-box), are mirrored on this host and refreshed on a schedule; the
   organization of rules (proxy groups, rule order, DNS baseline) is
   maintained by this backend's own skeleton, and never depends on any
   third-party override script.
4. **If it is valid, it must work:** as long as the input subscription or
   node is valid, the generated configuration must actually start in the
   kernel and carry real traffic; passing a static check alone does not
   count (see §9, the verification manual).
5. **Privacy by default, turned all the way up:** logs record no links or
   content; the mapping file is mode 0600; credentials never enter the
   code repository.

## 2. Overall architecture

```
Client (Mihomo / sing-box app)
        │  HTTPS fetch of short link / rule files
        ▼
Public entry (your own domain's CDN tunnel or reverse proxy, split by path)
        ├── /            → page service (static page)
        ├── /chain /conv /sub /version → page service
        ├── /c/<code> /m/<code> /s/<code>    → page service (generate after short-link resolution)
        ├── /shorten     → page service (POST, create short link)
        ├── /rules/...   → page service (rule mirror delivery)
        └── other paths  → subscription distribution / other self-hosted services (optional)
        ▼
Page service (subpage, single-file Python, loopback only)
        ├── generation: ingest engine → plain conversion / chain builder (own skeleton)
        ├── short-link storage links.json (0600)
        └── rule mirror rules_files/ (refreshed on schedule by refresh_rules.py)
        (all conversion is local to the page service; there is no
         external conversion backend)
```

Components:

| Component | Form | Responsibility |
|---|---|---|
| Page service | Single-file Python (standard-library http.server) | Static page, generation entry, short links, rule delivery |
| Text renderer | textchain.js (Node) | Plain and chain rendering for Surge / Loon / Quantumult X / V2Ray |
| Link export | export_links.py | Read-only links.json export for migration (counts on stdout only) |
| Skeleton files | skeleton_clash.json / skeleton_singbox.json | Own finalized proxy groups, rules, DNS and sniffing |
| Rule manifest | rules_manifest.json | Mapping from official source URLs to local mirror paths |
| Refresh script | refresh_rules.py + systemd timer | Scheduled fetch of official rules, validation, atomic replacement |
| Short-link storage | links.json | Short code → original parameter mapping (0600) |

## 3. Ingest engine (source-format normalization)

Before generation, every item the user supplies (a node link or a
subscription URL) is normalized into a node list:

- Four source types are supported: share links (URIs, one per line), Clash
  YAML, base64-encoded URI lists, and sing-box JSON. Mixed input is
  recognized item by item.
- When fetching a subscription, user-agent fallback runs in order: client
  UA → sing-box UA → browser UA, until parseable content is obtained
  (different providers return different formats for different UAs).
- Conversion must preserve faithfully: newer protocols such as anytls,
  ECH-related fields (`ech-opts` / `tls.ech`), Reality, and uTLS
  fingerprints must not be silently dropped.
- Node-level conversion is local: entry and exit are first converted
  separately into the target intermediate format (Clash via YAML,
  sing-box via JSON) by the in-house pipeline, then assembled by the
  chain builder. Plain conversion for all six formats
  (mihomo/singbox/v2ray/surge/loon/quanx) is rendered locally the
  same way; nothing is delegated to an external backend.

## Supported protocols

Input forms: share links, subscription URLs, base64 blocks, whole
Clash YAML, whole sing-box JSON (including WireGuard `endpoints`),
whole WireGuard `.conf` files (wg-quick / wgcf WARP profiles), and a
single pasted Clash YAML node without the `proxies:` wrapper (e.g. one
WireGuard node copied out of a Mihomo config), mixed freely.

| Protocol | Mihomo | sing-box | Surge | Loon | Quantumult X | V2Ray links |
|---|---|---|---|---|---|---|
| Shadowsocks | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| SSR | ✓ | — | — | — | — | — |
| SOCKS5 | ✓ | — | — | — | — | — |
| Hysteria | ✓ | — | — | — | — | — |
| NaiveProxy | ✓ | — | — | — | — | — |
| VMess | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| VLESS | ✓ | ✓ | — | ✓ | ✓ | ✓ |
| Trojan | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Hysteria2 | ✓ | ✓ | ✓ | ✓ | — | ✓ |
| TUIC | ✓ | ✓ | — | ✓ | — | ✓ |
| AnyTLS | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Snell | ✓ | — | ✓ | ✓ | — | — |
| GOST Relay | ✓ | — | — | — | — | — |
| HTTP(S) endpoint | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| WireGuard / WARP | ✓ | ✓ (endpoint) | ✓ | ✓ | — | ✓ (`wireguard://`) |
| MASQUE | ✓ | — | — | — | — | — |

Notes:

- WireGuard input: a whole `.conf` block, or a `wireguard://` /
  `wg://` link (private key in userinfo;
  `publickey`/`address`/`reserved`/`mtu`/`dns`/`presharedkey`/
  `keepalive` in the query). WARP is converted from the profile
  you provide (e.g. a wgcf-generated `.conf`); this tool does not
  register WARP accounts. wgcf profiles carry no `reserved`
  (client_id) — add a `Reserved = a,b,c` line to the `[Peer]`
  section or `reserved=a,b,c` to the link if your endpoint needs
  it; without it some WARP endpoints refuse the handshake.
  Multi-`Address` `.conf` files (e.g. a ULA plus a public /64,
  repeated lines or comma-separated) are supported: the public
  address is the exit source in single-value fields (Mihomo
  `ip`/`ipv6`, Surge `self-ip`, Loon `interface-ip`) regardless of
  order, sing-box/V2Ray keep every address public-first, and
  `AllowedIPs = ::/0` is preserved verbatim. A ULA-only interface
  stays ULA; nothing is invented.
- MASQUE input is a Mihomo YAML node (`type: masque`, e.g.
  generated by usque for WARP CONNECT-IP) or a whole WARP MASQUE
  account JSON block (`private_key` + `endpoint_pub_key` +
  `endpoint_v4`/`endpoint_v6`, as exported by registration
  tools), and converts to Mihomo only: sing-box stable has no
  MASQUE endpoint yet (1.15.0 alpha/beta), and
  Surge/Loon/Quantumult X have no MASQUE syntax. A MASQUE-only
  input targeting an unsupported format fails with an explicit
  message instead of silently dropping the node. For account
  JSON the main endpoint is used on port 443 (`endpoint_h2_*`
  is the HTTP/2 fallback, used with `network: h2` only when no
  main endpoint is present); account fields
  (`license`/`id`/`access_token`) never enter the output.
- MASQUE as a chain exit defaults to `network: h2`
  (CONNECT-IP over HTTP/2, TCP through the entry hop). An
  explicit `network:` in a YAML node is respected; plain
  (non-chain) conversion keeps the QUIC default.
- WireGuard nodes can sit in either chain tier: Mihomo chains via
  `dialer-proxy`, sing-box via endpoint `detour`, Surge via
  `underlying-proxy`, Loon via its Chain policy.
- Chain groups mirror AngelaMihomo: 默认代理 first, then the
  visible 链式落地 and 链式入口 select groups (each defaults
  to its hidden auto subgroup, with the tier's nodes manually
  selectable), policy groups after, region groups last. Exit
  nodes dial through the 链式入口 group (`dialer-proxy` /
  `detour`; Surge `underlying-proxy`, Loon Chain, Quantumult X
  `via-server`).
- Quantumult X has no WireGuard/MASQUE syntax; such nodes are
  skipped there (with a comment in the output) rather than
  emitted as broken lines.
- **True chain, no family bypass:** chain traffic rides entry ->
  exit for IPv4 and IPv6 alike; IPv4 never bypasses the entry
  hop, and no `ip_version: 6` reject rule is emitted. In chain
  output the Claude/AI/EHentai/TikTok/Crypto policy groups
  preselect 默认代理 (their region preselection — 美国 / 日本 —
  is kept in plain output only, because chain region groups are
  entry-side and preselecting one would bypass the exit), and
  远控工具 defaults to direct (Clash `DIRECT` / sing-box
  `direct`) with no 链式落地 member injected. Entry proxies lose
  any source `dialer-proxy`; exit proxies lose `ip-version`
  (sing-box entry `detour` is stripped the same way).
- **Loon / V2Ray chain boundaries, stated plainly:** Loon chains
  only through its Chain policy — pick `⛓ 链式代理` for the true
  chain; selecting 链式落地 alone bypasses the entry and rides
  the exit single-hop. V2Ray share links cannot express a chain
  at all, so a V2Ray chain link degrades to the exit tier's
  plaintext link set and the entry tier does not participate.
- **No public NAT64 (chain):** the generated config injects
  no public DNS64/NAT64 segment. A pure-IPv6 exit reaches
  IPv4 destinations only through its own NAT64; the node's
  own NAT64 fields (`dns`, `remote-dns-resolve`, a
  `64:ff9b::/96` entry in `allowed-ips` / `allowed_ips`,
  ...) are preserved exactly as provided, never stripped
  or rewritten. Without an exit-side NAT64 of its own, the
  IPv4 side of a pure-IPv6 exit does not connect --
  fail-closed, never a fallback to the entry hop; literal
  IPv4 addresses do not connect through a pure-IPv6 exit
  either.

## 4. Plain conversion

- Interface: `GET /conv?target=mihomo|singbox|v2ray|surge|loon|quanx&url=<urlencoded source list, | separated>`
  (`clash` is accepted as the mihomo alias), generated entirely by
  the in-house pipeline. `GET /sub?...` is a compatibility alias of
  `/conv` with the same six local formats; `GET /version` returns
  this service's own version.
- Only the short-link form is recommended externally (see §7); long links
  are kept only as an internal fallback for compatibility.

## 5. Chain builder (core algorithm)

Input: entry node list E and exit node list X (already converted to the
target intermediate format). Output: one complete client configuration,
assembled from the own skeleton only — there is no script or
built-in-merge fallback; a missing skeleton or a failed build raises a
clear error (fail-closed), aligned with the CF edition.

1. **Naming:** entry nodes keep their names; exit nodes carry the
   `⛓/ ` prefix. Collisions with each other or with group / reserved
   names gain a ` (2)`, ` (3)`, ... suffix.
2. **Chaining:** each exit node takes its second hop through the entry
   group: Clash `dialer-proxy: 链式入口`, sing-box `detour: 链式入口`
   (Surge `underlying-proxy`, Loon Chain, Quantumult X `via-server`).
3. **Groups (AngelaMihomo-aligned, same names for both targets):**
   `默认代理` first (defaulting to 链式落地), then the visible
   `链式落地` and `链式入口` select groups, each defaulting to its
   hidden auto subgroup (`链式落地-自动选择` / `链式入口-自动选择`)
   with the tier's nodes manually selectable; policy groups in the
   middle; entry-side region groups last (each region: hidden
   `-自动选择` url-test subgroup first, the region select group,
   hidden `-负载均衡` load-balance subgroup on Clash). There are no
   top-level 手动选择 / 负载均衡 / 故障转移 groups. Region
   assignment takes the longest match in UTF-16 code units (the CF
   edition's `m[0].length` measure, so a flag emoji counts 4); bare
   `SS` / `CF` code-only hits never create 南苏丹 / 中非共和国
   groups next to a real region hit. Region subgroups share one
   field template: own-origin mirror icon, tolerance 200.
4. **Automatic-group parameters:** chain and region auto subgroups
   probe `https://www.gstatic.com/generate_204` every 180s with
   tolerance 200, `lazy: false`, timeout 5000ms and
   `max-failed-times: 3` on Clash; the 自动选择 pool keeps its
   skeleton parameters. Established connections are not interrupted
   (`interrupt_exist_connections: false` on sing-box).
5. **DNS baseline:**
   - Bootstrap resolution (node hostnames) uses DoH/443 only (e.g.
     `https://223.5.5.5/dns-query#DIRECT`). **DoT/853 bootstrap is
     disabled:** measured carrier interference on TCP 853 once caused
     hundreds of cancelled dials overnight and dragged chain connection
     establishment to a halt.
   - Overseas domain resolution goes through the chain (nameserver tagged
     with the main selector); domestic domains use domestic DoH; fake-ip
     mode is on with a filter list (STUN-like traffic follows rule sets).
   - DNS is dual-stack (IPv4+IPv6): domestic resolvers carry v4+v6 DoH
     endpoints tagged `#DIRECT`, overseas resolvers v4+v6 endpoints
     tagged with the main selector, and there is no fallback.
   - sing-box side DNS servers: fakeip (with `inet6_range`), dns-cn /
     dns-cn6 (UDP direct to domestic resolvers), dns-remote (via
     the main selector; the formerly unreferenced dns-remote6
     server is removed), strategy `prefer_ipv4`; the
     ECH-dedicated server (IPv4 bootstrap) is in §5.2.
6. **Anti-leak package (both targets):**
   - WebRTC: STUN/TURN domain keywords and ports (3478/19302/5349)
     rejected.
   - LAN addresses and `.lan/.local/.home.arpa` go direct; public DNS
     endpoints are never direct-routed (foreign resolvers ride the
     proxy); plaintext outbound DNS on port 53 is rejected.
   - sing-box side: DNS returns reject for the ad rule set, and the routing
     layer blocks in sync.

### 5.1 Clash skeleton notes

- Top level: dns (fake-ip, nameserver-policy split by geosite), hosts,
  sniffer, tun, profile, geox-url (pointing at the in-house mirror, see
  §6 on the rule mirror; geo auto-update interval 7 days).
- rule-providers are all official `.mrs` (MetaCubeX meta-rules-dat),
  `interval: 86400`, URLs pointing at the in-house mirror
  `/rules/clash/<file>`.
- The direct group is built from 5 built-in direct proxies (dual-stack /
  IPv4-first / IPv6-first / IPv4-only / IPv6-only).
- Group icons point at this deployment's own mirror
  (`__PUBLIC_ORIGIN__/rules/icons/<name>.svg`, materialized to the
  deployer's origin; the 31 group icons (29 HiClash plus Claude/GitHub) are manifest entries
  refreshed like rule files). No `external-ui-url` is emitted: the
  config never downloads a third-party dashboard UI.

### 5.2 sing-box skeleton notes

- Top level: outbounds (chain dual groups + nodes + direct variants +
  REJECT placeholder + all selector/urltest groups), dns, route
  (final = 漏网之鱼), http_clients, inbounds (tun), log.
- rule_set are all official `.srs` (SagerNet sing-geosite / sing-geoip),
  `http_client` pointing at a direct client with `connect_timeout`,
  URLs pointing at the in-house mirror `/rules/singbox/<file>`.
- **Node normalization** (applied to every leaf node at assembly time,
  aligned with the existing behavior of community override scripts):
  - `domain_resolver` is always repointed to the domestic DNS label inside
    the skeleton (e.g. `dns-cn`); the legacy `domain_strategy` is folded
    into `domain_resolver.strategy` and then deleted.
  - Non-endpoint nodes are injected with `tcp_keep_alive: "60s"`,
    and `tcp_keep_alive_interval` is filled in as `"60s"` when missing.
  - A redundant `name` field inconsistent with the tag is deleted; the
    entry/exit detour is assigned uniformly by the builder (clear first,
    then set).
- **ECH self-consistency (the key pitfall; a complete sing-box
  configuration must carry it itself):** airport entry nodes often carry
  ECH, and their configuration list must be fetched at dial time with a
  DNS HTTPS-type query; but the anti-leak DNS rules reject HTTPS/SVCB
  queries wholesale, and the collision makes every connection through the
  exit report `fetch ECH config list: REFUSED` and the whole chain
  unusable. Some clients only repair ECH routing for self-assembled
  configurations and explicitly do not intervene for complete sing-box
  files, so the generating side must carry the fix itself, in three parts:
  1. **Embed at generation time:** on the server side, fetch the live
     ECHConfigList via DoH and write it into each ECH outbound's
     `tls.ech.config`. Note that sing-box requires PEM armor and the label
     must be `ECH CONFIGS` (with a space, hard-checked in source); writing
     `ECHCONFIG` fails startup with `invalid ECH configs pem`.
     The DNS record's TTL is only about 56 seconds, so relying on the
     client to fetch live would add a query to almost every batch of new
     connections; embedding is also a performance optimization.
  2. **Dedicated query channel as fallback:** add a DNS server `ech-dns`
     (AliDNS DoH, detoured to a direct outbound with `connect_timeout`),
     and insert routing rules for ECH query domains (e.g.
     `cloudflare-ech.com`) at the very front of the DNS rules (they must
     precede the reject rules). When the embedded copy expires, this
     keeps it alive.
  3. **Bare direct outbound trap:** a direct outbound used as a detour
     target that is "empty" (no fields at all) is rejected by sing-box
     1.15 with `detour to an empty direct outbound makes no sense` — it
     must be given a `connect_timeout` (e.g. `"8s"`).
- **Legacy remote rule-set field trap:** the old template's
  `"download_detour": "DIRECT"` is rejected by default in sing-box 1.15;
  use the top-level `http_clients` plus a rule set's `http_client`
  reference instead.

## 6. Rule mirror and scheduled updates

- **Manifest-driven:** every entry in `rules_manifest.json` carries an
  official source URL and a local relative path. Sources are official
  repositories only:
  - Mihomo: the `meta` branch of
    `raw.githubusercontent.com/MetaCubeX/meta-rules-dat` (`.mrs` rules)
    and the `release` branch (geoip.dat, geosite.dat, geoip.metadb,
    GeoLite2-ASN.mmdb).
  - sing-box: the `rule-set` branches of
    `raw.githubusercontent.com/SagerNet/sing-geosite` and
    `SagerNet/sing-geoip` (`.srs`).
  - Group icons: `dukangalex/HiClash` (`assets-v1`, 29 `.svg`, plus Claude/GitHub from this repo's `assets/icons/`
    files under `icons/` in the mirror).
  The manifest currently carries 113 entries (82 rule files +
  31 icons).
- **Generated configurations reference only the in-house mirror:**
  `https://<your domain>/rules/clash/...`,
  `.../rules/singbox/...`, `.../rules/icons/...`; clients refresh
  automatically on their own intervals (providers 24h, geox 7d),
  and the cadence is set by mirror freshness.
- **Refresh script** (refresh_rules.py): download each item → validate
  (every `.srs` must carry the SRS magic at any size, floor 16 bytes,
  aligned with the CF edition; other files have a 64-byte floor and
  binary files must not be HTML error pages; SVG must contain an
  `<svg` element and no `<html`) → write a temp file →
  `os.replace` atomic replacement;
  any failure keeps the old file. Results go to `rules_status.json`
  (time, success count, failure list), and the process exit code reflects
  failure.
- **Schedule:** a systemd timer runs once daily in the early morning (see
  the unit examples in §8), with a randomized delay of a few minutes and
  catch-up on missed runs (Persistent=true).
- The mirror directory is not inside the code repository and is maintained
  exclusively by the refresh script; on first deployment, run it manually
  once to fill the mirror, then switch the skeleton references over.

## 7. Short links

Long links expose the original subscription (including tokens) in plain
text in the URL, and are long and leaky. Short-link design:

- Creation: page `POST /shorten`, JSON body
  `{target, entry, exit}` (chain) or `{target, url}` (plain conversion),
  with an optional `code` custom suffix. Parameters travel in the request
  body, not the URL, so they never land in proxy logs.
- Codes: random codes are 10 characters (the alphabet deliberately drops
  lookalike characters such as 0/1/i/l/o, about 57^10 entropy space);
  custom codes are 3–32 characters, allowing letters, digits, `-`, `_`
  (the full character set — do not restrict user input with the random
  alphabet).
- Semantics: generating the same content again (same entry+exit, or same
  conversion source) reuses the existing code (idempotent); a custom code
  taken by different content → HTTP 409 prompting a different name; taken
  by the same content → returned directly.
- Resolution: `GET /m/<code>` yields a Mihomo configuration,
  `GET /s/<code>` a sing-box configuration, `GET /c/<code>` the format
  chosen at creation. **The format is decided by the path letter, not the
  code** — one code serves one entry+exit pair, and changing the letter
  switches the client format.
- Storage: `links.json` sits beside the service, mode 0600, written via
  temp file + atomic replacement, with an in-process lock against
  concurrent-write corruption.
- Page behavior: each of the two forms has an optional "custom suffix"
  input; generation goes through short links, and if the short-link
  service is unavailable the frontend automatically falls back to the long
  form (so the page never dies).

## 8. Deployment manual

Directory layout (example `/opt/subconv/`):

```
/opt/subconv/
├── landing_server.py        # page service (generation, short links, rule delivery)
├── skeleton_clash.json      # own skeleton
├── skeleton_singbox.json
├── rules_manifest.json      # rule manifest (113 items: 82 rules + 31 icons)
├── refresh_rules.py         # rule refresh
├── rules_files/             # mirror (clash/ singbox/ icons/ subdirectories)
├── rules_status.json        # refresh status (generated at runtime)
├── links.json               # short-link mapping (0600, generated at runtime)
├── textchain.js             # text-format renderer (Surge/Loon/QuanX/V2Ray, node)
├── check_skeleton_ef.py     # fail-closed guard checks
├── export_links.py          # read-only short-link export for migration
└── tools/node/              # Node.js runtime for textchain.js (if not system-wide)
```

systemd unit examples:

```ini
# subpage.service
[Unit]
Description=Subscription converter page service
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/subconv/landing_server.py
WorkingDirectory=/opt/subconv
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target

# rules-refresh.service
[Unit]
Description=Refresh self-hosted rule mirror from official sources
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/subconv/refresh_rules.py

# rules-refresh.timer
[Unit]
Description=Daily rule mirror refresh

[Timer]
OnCalendar=*-*-* 04:35:00
RandomizedDelaySec=900
Persistent=true

[Install]
WantedBy=timers.target
```

Public-entry split (tunnel ingress example; other reverse proxies are
equivalent rewrites):

```yaml
ingress:
  - hostname: sub.example.com
    path: ^/$
    service: http://127.0.0.1:<page port>
  - hostname: sub.example.com
    path: ^/chain$
    service: http://127.0.0.1:<page port>
  - hostname: sub.example.com
    path: ^/conv$
    service: http://127.0.0.1:<page port>
  - hostname: sub.example.com
    path: ^/sub$
    service: http://127.0.0.1:<page port>
  - hostname: sub.example.com
    path: ^/version$
    service: http://127.0.0.1:<page port>
  - hostname: sub.example.com
    path: ^/c/
    service: http://127.0.0.1:<page port>
  - hostname: sub.example.com
    path: ^/m/
    service: http://127.0.0.1:<page port>
  - hostname: sub.example.com
    path: ^/s/
    service: http://127.0.0.1:<page port>
  - hostname: sub.example.com
    path: ^/shorten$
    service: http://127.0.0.1:<page port>
  - hostname: sub.example.com
    path: ^/rules/
    service: http://127.0.0.1:<page port>
  - service: http_status:404
```

Deployment order (verify each step before moving to the next):

1. Deploy the page service, skeletons and manifest; first run
   `refresh_rules.py` to fill the mirror, then `curl` any rule file on
   this host to confirm 200 and a sensible size.
2. Configure public splitting; first verify `/version` and the home page,
   then long-link generation (one `/chain` and one `/conv`, one target
   each).
3. Verify short links: create → fetch each of the three letters → content
   format correct.
4. Enable the timer and trigger the service manually once to confirm the
   status file updates.
5. Only then replace the subscription addresses in clients with short
   links.

## 9. Verification manual (Definition of Done)

**Iron rule: passing static checks ≠ usable.** Pitfalls that `sing-box
check` cannot catch include an empty direct detour, legacy rule-set
fields, and rejected ECH queries — all of which only explode at startup or
runtime. Every class of output must pass all three layers of verification:

1. **Structural comparison:** field-level diff against the previous
   build's output — group rosters and members, rule lists, DNS, and node
   fields should show only expected differences (e.g. rule URLs switching
   to the mirror domain). When changing the builder, run old and new paths
   on the same input side by side (A/B) to eliminate false differences
   from subscription-source rotation.
2. **Kernel validation:** `mihomo -t -f <clash config>` and
   `sing-box check -c <sing-box config>` must both pass.
3. **Real kernel run:** actually start the generated sing-box configuration
   on the server (plus a local mixed inbound pointing at the main
   selector); requesting `https://www.gstatic.com/generate_204` through the
   chain should return 204, and requesting a regular site should return
   200; logs should show rule sets updating successfully from the in-house
   mirror, with no FATAL. The Clash side can be verified the same way with
   a real mihomo run or a client import.
4. **Real-device acceptance:** after a client updates its subscription,
   both the entry and exit groups should show latency numbers, and real
   web pages should open normally. On the latency display: the exit
   group's latency is the full cold-start two-hop handshake time (several
   times the entry leg's RTT), naturally higher than a single-hop client's
   connection-pool-reuse test numbers; this is normal — judge by actual
   browsing feel.

## 10. Operations and troubleshooting

- **Status:** `rules_status.json` shows the latest refresh result; service
  logs record only the generation path (e.g. `chain target=singbox
  path=own`), never links.
- **Version-update prompt:** the page carries its built-in version
  (`CURVER`, kept in step with the repo `VERSION` file and the page
  footer on every release) and, on load, fetches the repo's published
  `VERSION` from GitHub raw. Only a strictly newer version shows the
  update bar (linking to the repo); the result is cached in
  `localStorage` for a day, dismissing hides that version, and any
  fetch failure is silent. No subscription data is sent.
- **Rollback:** there is no builder fallback — a missing skeleton or a
  failed build is a clear, fail-closed error (no silently degraded
  config). Keep the previous service file backup for a quick rollback.
- **Fault table:**

| Symptom | Root cause | Fix |
|---|---|---|
| Massive cancelled dials on DoT 853 during subscription fetch | Bootstrap DNS used DoT/853, interfered with by the carrier | Switch bootstrap to DoH/443 (§5) |
| Chain shows no latency, `ECH ... REFUSED` | Live ECH queries collide with DNS reject rules | Embed ECH at generation + ech-dns fallback (§5.2) |
| Kernel startup FATAL `empty direct outbound` | Bare direct used as detour | Give direct a connect_timeout (§5.2) |
| Kernel startup FATAL `invalid ECH configs pem` | PEM label misspelled | Label must be `ECH CONFIGS` (with a space) |
| Rule sets failing to initialize at scale | Rule-set URL 404 (branch/filename drift) | Fix the manifest against the official repo's rule-set branch and refresh |
| Client speed test shows exit latency of seconds | Cold-start two-hop handshake measurement characteristic | Normal; judge by real-run feel (§9) |
| Short link 404 | Code does not exist, or ingress did not allow `/c/`/`/m/`/`/s/` | Check links.json and the entry split table |

## 11. Security and privacy checklist

- Original subscriptions live only in the server's `links.json` (0600);
  a short code is itself a credential — do not share it publicly. Custom
  codes are memorable but low-entropy; that trade-off is yours to make.
- Generation and fetch logs record only path types and results, never
  URLs, parameters or content.
- The service listens on loopback only; the only public exposure is the
  tunnel/reverse-proxy layer; administration goes over SSH.
- Credentials (tokens, keys) are not written into the code repository or
  into documents like this one; example values are placeholders throughout.
- **Duty to inform:** for any change touching user-data flows (where data
  lives, who it passes through), say so proactively, even when the
  conclusion is safe — never handle it silently.

## 12. Appendix: interface list

| Method and path | Purpose |
|---|---|
| `GET /` | Conversion page |
| `GET /version` | This service's own version |
| `GET /conv?target=&url=` | Plain conversion (in-house pipeline, all six formats) |
| `GET /sub?target=&url=` | Plain conversion (compatibility alias of `/conv`, same six local formats) |
| `GET /chain?target=&entry=&exit=` | Chain generation (long link, internal compatibility) |
| `POST /shorten` | Create short link (JSON body, optional custom code) |
| `GET /c/<code>` / `/m/` / `/s/` / `/g/` / `/l/` / `/q/` / `/v/` | Short-link fetch (adaptive / Mihomo / sing-box / Surge / Loon / Quantumult X / V2Ray) |
| `GET /rules/<clash\|singbox\|icons>/<file>` | Rule/icon mirror delivery (manifest files only) |

## Short-link migration export

`deploy/app/export_links.py` exports the short-link mapping read-only
for migration to another instance (e.g. the Prisma edition): it never
writes `links.json`, writes the export (mode 0600, it carries
subscription URLs) to the file argument, and prints counts only.

```bash
python3 export_links.py links.json export.json
# {"total": N, "chain": C, "conv": V, "skipped": S}
```

Each record carries `kind/target/url/entry/exit/name/traffic/used/
expire/xpacket/created/hits/identity`, missing fields filled with
null (`hits` with 0); `identity` is the sha256 of
`JSON.stringify([kind, entry, exit, url])`, the same identity the
importer recomputes. There is deliberately no HTTP export endpoint.

## Acknowledgments

This project stands on the following third-party work, and nothing else:

- **Rule data** — the rule files mirrored daily come from the official
  sources only:
  [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)
  for Mihomo, and SagerNet's
  [sing-geosite](https://github.com/SagerNet/sing-geosite) and
  [sing-geoip](https://github.com/SagerNet/sing-geoip) for sing-box.
  The mirror exists so a deployment serves these files from its own
  storage, unchanged.
- **GeoIP / ASN data** — the mirrored `geoip.metadb` /
  `GeoLite2-ASN.mmdb` geodata derives from MaxMind GeoLite2 data
  (via the MetaCubeX mirror above); GeoLite2 is a trademark of
  MaxMind, Inc., and the data is used under its license terms.
- **Group icons** — 29 of the 31 proxy-group icons come from
  [dukangalex/HiClash](https://github.com/dukangalex/HiClash)
  (`assets-v1`); they are mirrored into this deployment's own
  storage and served from the deployer's origin, unchanged.
- **Simple Icons** — the Claude and GitHub group icons
  (`assets/icons/Claude.svg`, `assets/icons/GitHub.svg`) are
  built from the Claude and GitHub glyphs in
  [Simple Icons](https://simpleicons.org/) (CC0 1.0). Claude
  is a trademark of Anthropic and GitHub is a trademark of
  GitHub, Inc.; the marks belong to their respective owners
  and are used only to label the corresponding proxy groups.
- **Page service** — single-file Python using only the standard library
  (`http.server`); zero third-party dependencies.
- **AliDNS DoH** — queried at generation time to resolve ECH
  configurations.
- **Sibling Cloudflare edition's deployment form** — the presentation of
  the separate subscription-chain-converter-cf repository (the Worker
  project at the repo root, the one-click deploy button, the quick-start
  layout) follows the shape popularized by
  [sublink-worker](https://github.com/7Sageer/sublink-worker).

Everything else — the builders, the chain assembly, the short links, the
skeleton and its rule organization — is original to this project.

---

<a id="chinese-edition"></a>

# 中文说明

# 自托管订阅转换与链式代理后端 · 落地实施文案

本文是一份可直接照着实施的工程规格：目标、架构、核心算法、参数定版、部署
手册、验证手册与运维手册。生成配置对齐 **Mihomo v1.19.35**：字段均在
该内核配置模式内，`dns.fake-ip-disable-mapping` 固定为 `false` 保留
IP→域名映射缓存，snell `userkey`、gost-relay `ws`/`ws-opts`、vless
xhttp `max-receive-buffer-per-stream` 等新字段转换不丢失。文中所有域名、端口、路径均为示例值
（`sub.example.com` 等），实施时替换为自己的即可。

> **Implementations / 落地形态**：本仓库含 VPS 落地实现（`deploy/`）。
> Cloudflare Workers 版为独立仓库
> [subscription-chain-converter-cf](https://github.com/dukangalex/subscription-chain-converter-cf)：
> 转换内核与本规格一致，部署与页面借鉴 sublink-worker 的形态
> （仓库根即 Worker 工程、一键部署按钮、快速上手指引）。

## 1. 目标与设计原则

1. **自托管、数据不出门**：转换在自己的服务器上完成，原始订阅地址（含
   token）只保存在服务器本地，不经过任何第三方转换服务。
2. **链式代理是一等公民**：入口（第一跳）× 出口（第二跳）的组合订阅与
   普通转换同等重要，生成的配置开箱即用。
3. **规则只用官方源、自己维护**：规则文件只取官方仓库（Mihomo 侧
   MetaCubeX、sing-box 侧 SagerNet），在本机做镜像并定时更新；规则的
   组织（策略组、规则顺序、DNS 基线）由后端自己的骨架维护，不依赖任何
   第三方覆写脚本。
4. **有效即能用**：只要输入是有效的订阅/节点，生成的配置必须能被内核
   真正启动并跑通流量；仅通过静态检查不算数（见第 7 章验证手册）。
5. **隐私默认拉满**：日志不记链接与内容；映射文件权限 0600；凭据不进
   代码仓库。

## 2. 总体架构

```
客户端 (Mihomo / sing-box App)
        │  HTTPS 拉取短链 / 规则文件
        ▼
公网入口（自有域名的 CDN 隧道或反向代理，按路径分流）
        ├── /            → 页面服务（静态页）
        ├── /chain /conv /sub /version → 页面服务
        ├── /c/<码> /m/<码> /s/<码>    → 页面服务（短链解析后生成）
        ├── /shorten     → 页面服务（POST，创建短链）
        ├── /rules/...   → 页面服务（规则镜像下发）
        └── 其余路径     → 订阅分发/其他自有服务（可选）
        ▼
页面服务 (subpage, 单文件 Python, 仅监听回环)
        ├── 生成：摄入引擎 → 普通转换 / 链式构建器（自有骨架）
        ├── 短链存储 links.json（0600）
        └── 规则镜像 rules_files/（refresh_rules.py 定时刷新）
        （全部转换都在页面服务本地完成，不依赖外部转换后端）
```

组件清单：

| 组件 | 形态 | 职责 |
|---|---|---|
| 页面服务 | 单文件 Python（标准库 http.server） | 静态页、生成入口、短链、规则下发 |
| 文本渲染器 | textchain.js（Node） | Surge / Loon / Quantumult X / V2Ray 的普通与链式渲染 |
| 短链导出 | export_links.py | 只读导出 links.json 供迁移（stdout 只打计数） |
| 骨架文件 | skeleton_clash.json / skeleton_singbox.json | 策略组、规则、DNS、嗅探的自有定版 |
| 规则清单 | rules_manifest.json | 官方源 URL → 本地镜像路径的映射表 |
| 刷新脚本 | refresh_rules.py + systemd timer | 定时拉取官方规则、校验、原子替换 |
| 短链存储 | links.json | 短码 → 原始参数映射（0600） |

## 3. 摄入引擎（源格式归一化）

生成前先把用户给的每一项（节点链接或订阅 URL）归一化为节点列表：

- 支持四类源：分享链接（URI，一行一个）、Clash YAML、base64 编码的
  URI 列表、sing-box JSON。混合填写时逐项识别。
- 抓取订阅时按 UA 顺序兜底：客户端 UA → sing-box UA → 浏览器 UA，
  直到拿到可解析内容（不同机场按 UA 返回不同格式）。
- 转换必须保真保留：anytls 等新协议、ECH 相关字段
  （`ech-opts` / `tls.ech`）、 Reality、uTLS 指纹等，不得静默丢弃。
- 节点级转换在本地完成：先把入口、出口分别转成目标中间格式
  （Clash 走 YAML、sing-box 走 JSON），再由链式构建器组装。
  六种格式（mihomo/singbox/v2ray/surge/loon/quanx）的普通转换
  同样全部本地渲染，不委托任何外部后端。

## 支持的协议

输入形态：分享链接、订阅地址、base64 整块、整块 Clash YAML、整块
sing-box JSON（含 WireGuard `endpoints`）、整块 WireGuard `.conf`
（wg-quick / wgcf 的 WARP 配置），以及不带 `proxies:` 头的单个
Clash YAML 节点（如从 Mihomo 配置里复制出的一个 WireGuard 节点），
可任意混填。

| 协议 | Mihomo | sing-box | Surge | Loon | Quantumult X | V2Ray 链接 |
|---|---|---|---|---|---|---|
| Shadowsocks | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| VMess | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| VLESS | ✓ | ✓ | — | ✓ | ✓ | ✓ |
| Trojan | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Hysteria2 | ✓ | ✓ | ✓ | ✓ | — | ✓ |
| TUIC | ✓ | ✓ | — | ✓ | — | ✓ |
| AnyTLS | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Snell | ✓ | — | ✓ | ✓ | — | — |
| GOST Relay | ✓ | — | — | — | — | — |
| HTTP(S) 端点 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| WireGuard / WARP | ✓ | ✓（endpoint） | ✓ | ✓ | — | ✓（`wireguard://`） |
| MASQUE | ✓ | — | — | — | — | — |

说明：

- WireGuard 输入：整块 `.conf`，或 `wireguard://` / `wg://` 链接
  （私钥在 userinfo，`publickey`/`address`/`reserved`/`mtu`/`dns`/
  `presharedkey`/`keepalive` 在 query）。WARP 按你提供的配置转换
  （如 wgcf 生成的 `.conf`），本工具不注册 WARP 账号。wgcf 配置不
  带 `reserved`（client_id）——端点需要时，在 `[Peer]` 段加一行
  `Reserved = a,b,c` 或在链接里加 `reserved=a,b,c`；缺失时部分
  WARP 端点会拒绝握手。多 `Address` 的 `.conf`（如 ULA 与公网
  /64 并存，多行或逗号分隔）同样支持：单值字段（Mihomo
  `ip`/`ipv6`、Surge `self-ip`、Loon `interface-ip`）不论顺序都
  以公网地址作出口源，sing-box/V2Ray 保留全部地址且公网在前，
  `AllowedIPs = ::/0` 原样保留；只有 ULA 时如实保留，不编造。
- MASQUE 输入是 Mihomo YAML 节点（`type: masque`，如 usque 为 WARP
  CONNECT-IP 生成的配置），或整块 WARP MASQUE 账号 JSON
  （`private_key` + `endpoint_pub_key` + `endpoint_v4`/`endpoint_v6`，
  注册工具导出的形态），只输出 Mihomo：sing-box 正式版尚无
  MASQUE endpoint（1.15.0 alpha/beta），Surge/Loon/Quantumult X
  也没有 MASQUE 语法。只给 MASQUE 节点却选不支持的格式时会明确
  报错，不静默丢弃。账号 JSON 取主端点、端口 443
  （`endpoint_h2_*` 是 HTTP/2 备选端点，仅在没有主端点时以
  `network: h2` 使用）；账号字段（`license`/`id`/`access_token`）
  不进产物。
- MASQUE 作链式出口时默认 `network: h2`（CONNECT-IP 走 HTTP/2，
  TCP 经入口）。YAML 节点里显式写的 `network:` 予以保留；
  普通转换保持 QUIC 默认。
- WireGuard 节点可放链式任一层：Mihomo 用 `dialer-proxy`、
  sing-box 用 endpoint `detour`、Surge 用 `underlying-proxy`、
  Loon 用 Chain 策略。
- 链式分组与 AngelaMihomo 一致：默认代理第一，其后是可见的
  链式落地与链式入口 select 组（各默认其隐藏自动子组，本层
  节点可手动选），策略组居中，地区组最后。出口节点经链式
  入口组拨号（`dialer-proxy` / `detour`；Surge
  `underlying-proxy`、Loon Chain、Quantumult X `via-server`）。
- Quantumult X 没有 WireGuard/MASQUE 语法，这类节点在那边跳过
  （产物里带注释说明），不输出坏行。
- **真链式，协议族不绕行**：链式流量 IPv4、IPv6 一律全程入口到
  出口，IPv4 不绕入口，产物不带 `ip_version: 6` reject 条。
  链式产物里 Claude/AI/EHentai/TikTok/Crypto 五个策略组预选
  「默认代理」（骨架的地区预选美国/日本只保留在普通产物——链式
  地区组是入口侧的，预选地区等于绕过出口单跳入口）；远控工具
  默认落点统一为直连（Clash `DIRECT` / sing-box `direct`），
  链式不注入链式落地。Clash 入口剥源 `dialer-proxy`、出口剥
  `ip-version`；sing-box 入口剥 `detour` 保持。
- **Loon / V2Ray 链式边界明示**：Loon 只有选「⛓ 链式代理」
  （Chain 策略）才是真链式，单独选中「链式落地」会绕过入口、
  只走出口单跳。V2Ray 分享链接表达不了链式，V2Ray 链式链接
  降级为出口节点的明文链接集，入口不参与。
- **不带公共 NAT64（链式）**：生成配置不注入公共
  DNS64/NAT64 段。纯 IPv6 出口接 IPv4 目标只靠出口自带
  的 NAT64；节点自身的 NAT64 字段（`dns`、
  `remote-dns-resolve`、`allowed-ips` / `allowed_ips`
  里的 `64:ff9b::/96` 等）原样保留，不删除不改写。出口
  没有自有 NAT64 时，纯 IPv6 出口的 IPv4 就不通——
  fail-closed，绝不回落入口；IP 字面量 IPv4 经纯 IPv6
  出口同样不通。

## 4. 普通转换

- 接口：`GET /conv?target=mihomo|singbox|v2ray|surge|loon|quanx&url=<urlencoded 源列表，| 分隔>`
  （`clash` 为 mihomo 别名），全部由自研管线本地生成。
  `GET /sub?...` 是 `/conv` 的兼容别名，同样六格式本地渲染；
  `GET /version` 返回本服务自有版本。
- 对外只推荐短链形式（见第 7 章），长链仅作内部兜底保留兼容。

## 5. 链式构建器（核心算法）

输入：入口节点列表 E、出口节点列表 X（已转成目标中间格式）。
输出：一份完整客户端配置，只由自有骨架组装——没有脚本回落、没有
内置合并回落；骨架缺失或构建失败明确报错（fail-closed），与 CF 版
对齐。

1. **命名**：入口节点保留原名；出口节点加 `⛓/ ` 前缀。与彼此或与
   分组名/保留名相撞时加 ` (2)`、` (3)` 等后缀。
2. **串联**：每个出口节点第二跳经入口组：Clash 用
   `dialer-proxy: 链式入口`，sing-box 用 `detour: 链式入口`
   （Surge `underlying-proxy`、Loon Chain、Quantumult X
   `via-server`）。
3. **分组（与 AngelaMihomo 一致，两种目标同名）**：`默认代理`
   第一（默认链式落地），其后是可见的 `链式落地` 与 `链式入口`
   select 组，各默认其隐藏自动子组（`链式落地-自动选择` /
   `链式入口-自动选择`），本层节点可手动选；策略组居中；入口侧
   地区组最后（每地区：隐藏 `-自动选择` url-test 子组在前、地区
   select 组、Clash 另有隐藏 `-负载均衡` 子组）。没有顶层
   手动选择 / 负载均衡 / 故障转移组。地区归属按 UTF-16 代码单元
   长度取最长匹配（与 CF 版 `m[0].length` 同口径，旗帜 emoji 计
   4）；裸 `SS` / `CF` 代码命中在有真实地区命中时不生成
   南苏丹 / 中非共和国组。地区子组共用一套字段模板：自有 origin
   镜像图标、tolerance 200。
4. **自动组参数**：链式与地区自动子组每 180 秒探测
   `https://www.gstatic.com/generate_204`，tolerance 200；Clash
   另设 `lazy: false`、超时 5000ms、`max-failed-times: 3`；
   自动选择池保留骨架参数。已连接不中断（sing-box
   `interrupt_exist_connections: false`）。
5. **DNS 基线**：
   - 引导解析（节点域名）只用 DoH/443（如
     `https://223.5.5.5/dns-query#DIRECT`）。**禁用 DoT/853 引导**：
     实测运营商对 TCP 853 存在干扰，曾出现一夜数百次拨号被取消、
     链式连接建立被拖死。
   - 海外域名解析经链路（nameserver 标注主选择器），国内域名走国内
     DoH；fake-ip 模式开启并配过滤名单（STUN 类走规则集）。
   - DNS 双栈（IPv4+IPv6）：国内解析带 v4+v6 DoH 端点并标
     `#DIRECT`，海外解析带 v4+v6 端点并标主选择器，无 fallback。
   - sing-box 侧 DNS 服务器：fakeip（带 `inet6_range`）、dns-cn /
     dns-cn6（UDP 直连国内解析）、dns-remote（经主选择器；原先
     无引用的 dns-remote6 死服务器已删除），策略
     `prefer_ipv4`；ECH 专用服务器
     （IPv4 引导）见第 5.2 节。
6. **防泄漏包**（两目标都要）：
   - WebRTC：STUN/TURN 域名关键字与端口（3478/19302/5349）拒绝。
   - 局域网地址、`.lan/.local/.home.arpa` 直连；公共 DNS 端点
     永不直连（海外解析走代理）；DNS 端口 53 的明文外发拒绝。
   - sing-box 侧 DNS 对广告规则集返回拒绝、路由层同步拦截。

### 5.1 Clash 骨架要点

- 顶层：dns（fake-ip、nameserver-policy 按 geosite 分流）、hosts、
  sniffer、tun、profile、geox-url（指向自家镜像，见第 6 章规则镜像；
  geo 自动更新间隔 7 天）。
- rule-providers 全部为官方 `.mrs`（MetaCubeX meta-rules-dat），
  `interval: 86400`，URL 指向自家镜像 `/rules/clash/<文件>`。
- 直连组由 5 个内置 direct 代理构成（双栈 / IPv4 优先 / IPv6 优先 /
  仅 IPv4 / 仅 IPv6）。
- 分组图标指向本部署自有镜像
  （`__PUBLIC_ORIGIN__/rules/icons/<名>.svg`，生成时替换为部署者
  origin；31 条分组图标（29 条 HiClash 加 Claude/GitHub）是清单条目、随规则文件一同刷新）。
  产物不带 `external-ui-url`：绝不下载第三方仪表盘 UI。

### 5.2 sing-box 骨架要点

- 顶层：outbounds（链式双组 + 节点 + direct 变体 + REJECT 占位 +
  全部 selector/urltest 组）、dns、route（final = 漏网之鱼）、
  http_clients、inbounds（tun）、log。
- rule_set 全部为官方 `.srs`（SagerNet sing-geosite / sing-geoip），
  `http_client` 指向一个带 `connect_timeout` 的 direct 客户端，
  URL 指向自家镜像 `/rules/singbox/<文件>`。
- **节点规范化**（组装时对每个叶子节点执行，与社区覆写脚本的既有
  行为对齐）：
  - `domain_resolver` 一律改指骨架内的国内 DNS 标签（如 `dns-cn`）；
    旧式 `domain_strategy` 折叠进 `domain_resolver.strategy` 后删除。
  - 非 endpoint 节点注入 `tcp_keep_alive: "60s"`，
    `tcp_keep_alive_interval` 缺失时补 `"60s"`。
  - 与 tag 不一致的冗余 `name` 字段删除；入口/出口的 detour 由构建器
    统一赋值（先清后设）。
- **ECH 自洽（关键坑，完整 sing-box 配置必须自带）**：机场入口节点常
  带 ECH，其配置列表要在拨号时用 DNS 的 HTTPS 型查询实时拉取；而防
  泄漏 DNS 规则会整体拒绝 HTTPS/SVCB 查询，两者相撞的结果是每条经
  出口的连接报 `fetch ECH config list: REFUSED`、整条链不可用。
  部分客户端只对自拼配置做 ECH 路由修复、对完整的 sing-box 文件
  明确不干预，所以生成端必须自带修复，三件套：
  1. **生成时内嵌**：在服务器侧经 DoH 拉取实时的 ECHConfigList，
     写进各 ECH 出站的 `tls.ech.config`。注意 sing-box 要求 PEM
     装甲且标签必须是 `ECH CONFIGS`（带空格，源码硬校验），写成
     `ECHCONFIG` 会报 `invalid ECH configs pem` 启动失败。
     该 DNS 记录 TTL 只有约 56 秒，靠客户端实时拉取等于几乎每批
     新连接都多一趟查询，内嵌同时也是性能优化。
  2. **专用查询通道兜底**：新增 DNS 服务器 `ech-dns`（AliDNS DoH，
     detour 到一个带 `connect_timeout` 的 direct 出站），并把 ECH
     查询域名（如 `cloudflare-ech.com`）的路由规则插到 DNS 规则
     最前面（必须在 reject 规则之前）。内嵌过期时靠它续命。
  3. **裸 direct 出站陷阱**：被用作 detour 目标的 direct 出站若是
     “空”的（无任何字段），sing-box 1.15 会以
     `detour to an empty direct outbound makes no sense` 拒绝
     启动——务必给它 `connect_timeout`（如 `"8s"`）。
- **远程规则集旧字段陷阱**：老模板里的
  `"download_detour": "DIRECT"` 在 sing-box 1.15 默认被拒，必须改
  用顶层 `http_clients` + 规则集 `http_client` 引用。

## 6. 规则镜像与定时更新

- **清单驱动**：`rules_manifest.json` 每条含官方源 URL 与本地相对
  路径。来源只有官方仓库：
  - Mihomo：`raw.githubusercontent.com/MetaCubeX/meta-rules-dat`
    的 `meta` 分支（`.mrs` 规则）与 `release` 分支（geoip.dat、
    geosite.dat、geoip.metadb、GeoLite2-ASN.mmdb）。
  - sing-box：`raw.githubusercontent.com/SagerNet/sing-geosite` 与
    `SagerNet/sing-geoip` 的 `rule-set` 分支（`.srs`）。
  - 分组图标：`dukangalex/HiClash`（`assets-v1`，29 条 `.svg`，加本仓 `assets/icons/` 的 Claude/GitHub，
    镜像内 `icons/` 子目录）。
  清单现行 113 条（82 条规则文件 + 31 条图标）。
- **生成配置只引用自家镜像**：`https://<你的域名>/rules/clash/...`、
  `.../rules/singbox/...`、`.../rules/icons/...`，客户端按各自间隔
  （provider 24h、geox 7d）自动刷新，节奏由镜像新鲜度决定。
- **刷新脚本**（refresh_rules.py）：逐条下载 → 校验（`.srs`
  一律验 SRS 魔数、下限 16 字节，与 CF 版对齐；其余文件 64 字节
  下限、二进制文件不得是 HTML 错误页；SVG 须含 `<svg` 元素且不含
  `<html`）→ 写临时文件 →
  `os.replace` 原子替换；任一失败保留旧文件。结果写入
  `rules_status.json`（时间、成功数、失败清单），进程退出码反映失败。
- **定时**：systemd timer 每日凌晨执行一次（见第 8 章单元示例），
  随机延迟数分钟，错过可补跑（Persistent=true）。
- 镜像目录不在代码仓库内，由刷新脚本独占维护；首次部署先手动跑
  一次灌满，再切换骨架引用。

## 7. 短链接

长链接把原始订阅（含 token）明文摊在 URL 里，又长又泄密。短链设计：

- 创建：页面 `POST /shorten`，JSON 体
  `{target, entry, exit}`（链式）或 `{target, url}`（普通转换），
  可选 `code` 自定义后缀。参数走请求体不走 URL，避免落进代理日志。
- 码：随机码 10 位（字母表刻意去掉 0/1/i/l/o 等形近字符，约 57^10
  熵空间）；自定义码 3–32 位，允许字母、数字、`-`、`_`（全字符集，
  不要拿随机字母表去卡用户输入）。
- 语义：同一份内容（入口+出口或转换源相同）重复生成 → 复用已有码
  （幂等）；自定义码被不同内容占用 → HTTP 409 提示换名；被同内容
  占用 → 直接返回。
- 解析：`GET /m/<码>` 出 Mihomo 配置、`GET /s/<码>` 出 sing-box
  配置、`GET /c/<码>` 按创建时格式出。**格式由路径字母决定，与码
  无关**——同一对入口出口只需一个码，改字母即切换客户端格式。
- 存储：`links.json` 与服务同目录，权限 0600，写时临时文件 +
  原子替换，加进程内锁防并发写坏。
- 页面行为：两个表单各有一个“自定义后缀”可选输入；生成走短链，
  短链服务不可用时前端自动回退到长链格式（保证页面永不死）。

## 8. 部署手册

目录布局（示例 `/opt/subconv/`）：

```
/opt/subconv/
├── landing_server.py        # 页面服务（含生成、短链、规则下发）
├── skeleton_clash.json      # 自有骨架
├── skeleton_singbox.json
├── rules_manifest.json      # 规则清单（113 条：82 规则 + 31 图标）
├── refresh_rules.py         # 规则刷新
├── rules_files/             # 镜像（clash/ singbox/ icons/ 子目录）
├── rules_status.json        # 刷新状态（运行时生成）
├── links.json               # 短链映射（0600，运行时生成）
├── textchain.js             # 文本格式渲染器（Surge/Loon/QuanX/V2Ray，node）
├── check_skeleton_ef.py     # fail-closed 守卫检查
├── export_links.py          # 只读导出短链供迁移
└── tools/node/              # textchain.js 的 Node.js 运行时（系统无 node 时）
```

systemd 单元示例：

```ini
# subpage.service
[Unit]
Description=Subscription converter page service
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/subconv/landing_server.py
WorkingDirectory=/opt/subconv
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target

# rules-refresh.service
[Unit]
Description=Refresh self-hosted rule mirror from official sources
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/subconv/refresh_rules.py

# rules-refresh.timer
[Unit]
Description=Daily rule mirror refresh

[Timer]
OnCalendar=*-*-* 04:35:00
RandomizedDelaySec=900
Persistent=true

[Install]
WantedBy=timers.target
```

公网入口分流（以隧道 ingress 为例，其他反代等价改写）：

```yaml
ingress:
  - hostname: sub.example.com
    path: ^/$
    service: http://127.0.0.1:<页面端口>
  - hostname: sub.example.com
    path: ^/chain$
    service: http://127.0.0.1:<页面端口>
  - hostname: sub.example.com
    path: ^/conv$
    service: http://127.0.0.1:<页面端口>
  - hostname: sub.example.com
    path: ^/sub$
    service: http://127.0.0.1:<页面端口>
  - hostname: sub.example.com
    path: ^/version$
    service: http://127.0.0.1:<页面端口>
  - hostname: sub.example.com
    path: ^/c/
    service: http://127.0.0.1:<页面端口>
  - hostname: sub.example.com
    path: ^/m/
    service: http://127.0.0.1:<页面端口>
  - hostname: sub.example.com
    path: ^/s/
    service: http://127.0.0.1:<页面端口>
  - hostname: sub.example.com
    path: ^/shorten$
    service: http://127.0.0.1:<页面端口>
  - hostname: sub.example.com
    path: ^/rules/
    service: http://127.0.0.1:<页面端口>
  - service: http_status:404
```

部署顺序（每步验证后再下一步）：

1. 部署页面服务与骨架、清单，先跑 `refresh_rules.py` 灌满镜像，
   本机 `curl` 任选一个规则文件确认 200 且大小合理。
2. 配好公网分流，先验 `/version` 与首页，再验长链生成
   （`/chain`、`/conv` 各一份，目标各一）。
3. 验短链：创建 → 三种字母各拉一次 → 内容格式正确。
4. 启用 timer，手动触发一次服务确认状态文件更新。
5. 最后才把客户端里的订阅地址换成短链。

## 9. 验证手册（ Definition of Done ）

**铁律：静态检查通过 ≠ 能用。** `sing-box check` 查不出的坑包括
空 direct detour、规则集旧字段、ECH 查询被拒等，全是启动/运行时
才炸。每类产物必须走完三层验证：

1. **结构对照**：与上一版产物做字段级 diff——分组名单与成员、规则
   列表、DNS、节点字段应仅有预期差异（如规则 URL 换镜像域名）。
   改构建器时用同一份输入同时跑新旧两条路径对照（A/B），消除订阅
   源内容轮换带来的假差异。
2. **内核校验**：`mihomo -t -f <clash 配置>`、
   `sing-box check -c <sing-box 配置>` 均须通过。
3. **真内核实跑**：在服务器上用生成的 sing-box 配置实际启动
   （另加一个本地 mixed 入口指向主选择器），经链路请求
   `https://www.gstatic.com/generate_204` 应得 204，再请求一个
   常规站点应得 200；日志中应看到规则集从自家镜像更新成功、
   无 FATAL。Clash 侧同理可用 mihomo 实跑或客户端导入验证。
4. **真机验收**：客户端更新订阅后，入口组、出口组均应有延迟数值，
   实际打开网页正常。延迟显示原理：出口组延迟是冷启动两跳握手的
   全程耗时（入口腿 RTT 的数倍），天然高于单跳客户端复用连接池
   的测速数字，属正常现象，以实际浏览体感为准。

## 10. 运维与故障速查

- **状态查看**：`rules_status.json` 看最近一次刷新结果；服务日志
  只记生成路径（如 `chain target=singbox path=own`），不记链接。
- **版本提示机制**：页面内置当前版本（`CURVER`，每次发版与仓库
  `VERSION` 文件、页面页脚三处同步），加载时拉取仓库在 GitHub
  raw 发布的 `VERSION` 比对；只有严格更新的版本才显示更新条
  （链到仓库），结果在 `localStorage` 缓存一天，点「知道了」
  只隐藏该版本，拉取失败静默。不发送任何订阅数据。
- **回退**：构建器没有回落——骨架缺失或构建失败是明确的
  fail-closed 报错（不静默产出降级配置）。保留上一版服务文件
  备份即可快速回滚。
- **故障表**：

| 症状 | 根因 | 处理 |
|---|---|---|
| 订阅拉取时 DoT 853 大量拨号取消 | 引导 DNS 用了 DoT/853，被运营商干扰 | 引导改 DoH/443（第 5 章） |
| 链式无延迟、`ECH ... REFUSED` | ECH 实时查询撞 DNS reject 规则 | 生成端内嵌 ECH + ech-dns 兜底（5.2） |
| 内核启动 FATAL `empty direct outbound` | 裸 direct 被用作 detour | 给 direct 补 connect_timeout（5.2） |
| 内核启动 FATAL `invalid ECH configs pem` | PEM 标签写错 | 标签须为 `ECH CONFIGS`（带空格） |
| 规则集初始化大面积失败 | 规则集 URL 404（分支/文件名漂移） | 对照官方仓库 rule-set 分支修正清单并刷新 |
| 客户端测速显示出口延迟数秒 | 冷启动两跳握手的测度特性 | 正常；以实跑体感为准（第 9 章） |
| 短链 404 | 码不存在或 ingress 未放行 `/c/`/`/m/`/`/s/` | 查 links.json 与入口分流表 |

## 11. 安全与隐私清单

- 原始订阅只存服务器 `links.json`（0600）；短码即凭证，不公开分享，
  自定义码可记性强但熵低，权衡自担。
- 生成与拉取的日志只记路径类型与结果，不记 URL、参数与内容。
- 服务只监听回环，公网暴露面只有隧道/反代一层；管理操作走 SSH。
- 凭据（token、密钥）不写进代码仓库、不写进本文这类文档；示例值
  一律占位。
- **知情义务**：凡涉及用户数据流向的变更（数据存在哪、经过谁），
  即便结论是安全的，也要主动说明，不默默处理。

## 12. 附录：接口清单

| 方法与路径 | 用途 |
|---|---|
| `GET /` | 转换页面 |
| `GET /version` | 本服务自有版本 |
| `GET /conv?target=&url=` | 普通转换（自研管线，六格式） |
| `GET /sub?target=&url=` | 普通转换（`/conv` 兼容别名，同样六格式本地渲染） |
| `GET /chain?target=&entry=&exit=` | 链式生成（长链，内部兼容用） |
| `POST /shorten` | 创建短链（JSON 体，可选自定义码） |
| `GET /c/<码>` / `/m/` / `/s/` / `/g/` / `/l/` / `/q/` / `/v/` | 短链拉取（自适应 / Mihomo / sing-box / Surge / Loon / Quantumult X / V2Ray） |
| `GET /rules/<clash|singbox|icons>/<文件>` | 规则/图标镜像下发（仅清单内文件） |

## 短链迁移导出

`deploy/app/export_links.py` 只读导出短链映射供迁移到另一实例
（如 Prisma 版）：绝不写 `links.json`，导出写到文件参数
（0600，内含订阅地址），stdout 只打计数。

```bash
python3 export_links.py links.json export.json
# {"total": N, "chain": C, "conv": V, "skipped": S}
```

每条记录含 `kind/target/url/entry/exit/name/traffic/used/expire/
xpacket/created/hits/identity`，缺字段补 null（`hits` 补 0）；
`identity` 为 `JSON.stringify([kind, entry, exit, url])` 的
sha256，与导入端重算口径一致。刻意不设 HTTP 导出端点。

## 13. 致谢

本项目立足于以下第三方成果，别无其他：

- **规则数据**——每日镜像的规则文件只取官方源：
  Mihomo 侧 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)，
  sing-box 侧 SagerNet 的
  [sing-geosite](https://github.com/SagerNet/sing-geosite) 与
  [sing-geoip](https://github.com/SagerNet/sing-geoip)。
  镜像存在的意义，是让一次部署从自己的存储原样提供这些文件。
- **GeoIP / ASN 数据**——镜像的 `geoip.metadb` /
  `GeoLite2-ASN.mmdb` 地理数据源自 MaxMind GeoLite2 数据（经上文
  MetaCubeX 镜像）；GeoLite2 是 MaxMind, Inc. 的商标，数据按其
  许可条款使用。
- **分组图标**——31 条策略组图标中 29 条来自
  [dukangalex/HiClash](https://github.com/dukangalex/HiClash)
  （`assets-v1`）；镜像进本部署自有存储、由部署者 origin 原样
  下发。
- **Simple Icons**——Claude 与 GitHub 分组图标
  （`assets/icons/Claude.svg`、`assets/icons/GitHub.svg`）由
  [Simple Icons](https://simpleicons.org/)（CC0 1.0）的
  Claude、GitHub glyph 制作。Claude 为 Anthropic 的商标，
  GitHub 为 GitHub, Inc. 的商标；商标归各自权利人所有，
  此处仅用于标识对应的策略组。
- **页面服务**——单文件 Python，只用标准库（`http.server`），
  零第三方依赖。
- **阿里 DNS 的 DoH**——生成时查询它解析 ECH 配置。
- **姊妹 Cloudflare 版的部署形态**——独立仓库
  subscription-chain-converter-cf 的呈现方式（仓库根即 Worker 工程、
  一键部署按钮、快速上手指引）沿用了
  [sublink-worker](https://github.com/7Sageer/sublink-worker) 带起的形态。

其余一切——构建器、链式组装、短链、骨架及其规则组织——均为本项目自有。
