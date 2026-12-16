#!/usr/bin/env python3
"""Landing page + chain-merge service for the private converter.

Serves on 127.0.0.1:18081 by default (env SUBPAGE_PORT), reached
publicly via a tunnel or reverse proxy:
  GET /        self-contained converter page (normal + chain modes)
  GET /chain   chained-proxy subscription generator:
               ?target=singbox|clash&entry=<items>&exit=<items>
               items = node URIs and/or subscription URLs joined by |

Node ingestion and config generation are done locally (the bundled
subconverter build cannot parse VLESS nodes from any source format).
Group/rule skeletons in templates/ were captured from subconverter
output, so generated configs keep the same shape as before.
  sing-box: exit outbounds get detour -> entry selector
  clash/mihomo: exit proxies get dialer-proxy -> entry group
"""
import base64
import copy
import datetime
import json
import os
import re
import secrets
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/126.0 Safari/537.36")
GROUP_TYPES = {"selector", "urltest"}
BUILTIN_TYPES = {"direct", "block", "dns"}
ENTRY_GROUP = "⛓ 入口选择"
SENTINEL = "\x00NODES\x00"
PAGE_PORT = int(os.environ.get("SUBPAGE_PORT", "18081"))
CONVERTER_BASE = os.environ.get(
    "SUBCONVERTER_URL", "http://127.0.0.1:18080").rstrip("/")
TPL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")


# ---------------------------------------------------------------- skeletons
def _load_skeletons():
    import yaml
    sb = json.load(open(os.path.join(TPL_DIR, "singbox.json")))
    for o in sb["outbounds"]:
        if o.get("outbounds"):
            o["outbounds"] = [SENTINEL if m == "SkeletonNode" else m
                              for m in o["outbounds"]]
    sb["outbounds"] = [o for o in sb["outbounds"] if o.get("tag") != "SkeletonNode"]
    cl = yaml.safe_load(open(os.path.join(TPL_DIR, "clash.yaml")))
    for g in cl.get("proxy-groups") or []:
        if g.get("proxies"):
            g["proxies"] = [SENTINEL if m == "SkeletonNode" else m
                            for m in g["proxies"]]
    cl["proxies"] = [p for p in cl.get("proxies") or []
                     if p.get("name") != "SkeletonNode"]
    return sb, cl


SB_SKEL, CL_SKEL = _load_skeletons()


# ------------------------------------------------------------- URI -> node
def _unq(s):
    return urllib.parse.unquote(s or "")


def _b64d(s):
    s = "".join(s.split())
    return base64.b64decode(s + "=" * (-len(s) % 4))


def _xhttp_window(v):
    # Mihomo v1.19.35 xhttp-opts.max-receive-buffer-per-stream
    # (bytes, HTTP/2 only; 0 = library default). The kernel
    # rejects values outside 0..2147483647, so an out-of-range
    # input is dropped rather than emitted into a config the
    # core would refuse. Mirrors the CF edition's xhttpWindow.
    if v is None or v == "" or isinstance(v, bool):
        return None
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    if isinstance(v, float) and not v.is_integer():
        return None
    return n if 0 <= n <= 2147483647 else None


def _apply_transport(node, q):
    # splithttp is the pre-rename alias of xhttp; normalize so
    # every downstream path sees one transport name.
    net = (q.get("type") or ["tcp"])[0].lower()
    if net == "splithttp":
        net = "xhttp"
    node["network"] = net
    if net == "ws":
        ws = {}
        if q.get("path"):
            ws["path"] = q["path"][0]
        if q.get("host"):
            ws["headers"] = {"Host": q["host"][0]}
        if ws:
            node["ws-opts"] = ws
    elif net == "grpc":
        if q.get("serviceName"):
            node["grpc-opts"] = {"grpc-service-name": q["serviceName"][0]}
    elif net == "xhttp":
        # XHTTP: capture the full parameter set so emitters can
        # either keep the node native (Mihomo, opt-in) or degrade
        # it to WebSocket with path/host intact (everywhere else).
        # The xmux connection-reuse settings ride in the "extra"
        # JSON (Xray-style keys) and map to Mihomo's reuse-settings
        # (kebab-case keys). Mirrors the CF edition's applyTransport.
        xh = {}
        if q.get("path"):
            xh["path"] = q["path"][0]
        if q.get("host"):
            xh["host"] = q["host"][0]
        xh["mode"] = (q.get("mode") or ["auto"])[0] or "auto"
        # The deployment target is a Cloudflare-fronted Worker, and
        # the CF edge rejects POSTs carrying Content-Type:
        # application/grpc (verified live 2026-12-06 by the
        # integration edition); no-grpc-header turns it off.
        xh["no-grpc-header"] = True
        extra = (q.get("extra") or [None])[0]
        if extra:
            try:
                ex = json.loads(extra) or {}
                # x-padding-obfs-mode is the master switch: Mihomo
                # only honors the padding key/header/placement when
                # it is true; without it the server-side feature
                # check never matches.
                if ex.get("xPaddingObfsMode"):
                    xh["x-padding-obfs-mode"] = True
                for src, dst in (
                        ("xPaddingKey", "x-padding-key"),
                        ("xPaddingHeader", "x-padding-header"),
                        ("xPaddingPlacement", "x-padding-placement"),
                        ("xPaddingMethod", "x-padding-method")):
                    if ex.get(src):
                        xh[dst] = str(ex[src])
                win = _xhttp_window(
                    ex.get("maxReceiveBufferPerStream",
                           ex.get("max-receive-buffer-per-stream")))
                if win is not None:
                    xh["max-receive-buffer-per-stream"] = win
                dl = ex.get("downloadSettings",
                            ex.get("download-settings"))
                if isinstance(dl, dict):
                    ds = {}
                    dwin = _xhttp_window(
                        dl.get("maxReceiveBufferPerStream",
                               dl.get("max-receive-buffer-per-stream")))
                    if dwin is not None:
                        ds["max-receive-buffer-per-stream"] = dwin
                    if dl.get("path"):
                        ds["path"] = str(dl["path"])
                    if dl.get("host"):
                        ds["host"] = str(dl["host"])
                    if isinstance(dl.get("headers"), dict):
                        ds["headers"] = dl["headers"]
                    if ds:
                        xh["download-settings"] = ds
                xm = ex.get("xmux")
                if isinstance(xm, dict):
                    rs = {}
                    for src, dst in (
                            ("maxConnections", "max-connections"),
                            ("maxConcurrency", "max-concurrency"),
                            ("cMaxReuseTimes", "c-max-reuse-times"),
                            ("hMaxRequestTimes", "h-max-request-times"),
                            ("hMaxReusableSecs", "h-max-reusable-secs"),
                            ("hKeepAlivePeriod", "h-keep-alive-period")):
                        v = xm.get(src)
                        if v is not None and v != "":
                            rs[dst] = v
                    if rs:
                        xh["reuse-settings"] = rs
            except Exception:
                pass  # malformed extra: path/host/mode still apply
        qwin = _xhttp_window(
            (q.get("max-receive-buffer-per-stream")
             or q.get("maxReceiveBufferPerStream") or [None])[0])
        if qwin is not None:
            xh["max-receive-buffer-per-stream"] = qwin
        node["xhttp-opts"] = xh
        if q.get("alpn"):
            node["alpn"] = [s.strip() for s in q["alpn"][0].split(",")
                            if s.strip()]


def _apply_xhttp_policy(nodes, target, xhttp_packet=False):
    """Mirror of the CF edition's applyXhttpPolicy. Mihomo
    consumes xhttp natively (verified on current kernels
    2026-12-13), so clash output keeps it by default with
    mode/host/path/sni/alpn exactly as the link stated them; a
    deployment serving older kernels can opt out with
    XHTTP_NATIVE=0. v2ray share links always keep it. sing-box
    has no xhttp transport, and neither do the Surge/Loon/QuanX
    formats, so there the node degrades to WebSocket with the
    same path/host — and says so in its name, never silently."""
    native = (os.environ.get("XHTTP_NATIVE") != "0"
              and target == "clash")
    if native or target == "v2ray":
        # Stream modes send one never-ending request body; behind
        # the Cloudflare edge that body is held and the node hangs
        # (measured 2026-12-06), while packet-up passes. The
        # converter cannot know where the server sits, so a
        # kept-native stream-mode node carries the warning in its
        # name; the mode itself is left as the link stated it.
        mark = "（stream模式，CF后需packet-up）"
        packet_mark = "（已自动改packet-up）"
        for n in nodes:
            if str(n.get("network") or "").lower() != "xhttp":
                continue
            xh = n.setdefault("xhttp-opts", {})
            mode = str(xh.get("mode") or "").lower()
            if mode not in ("stream-up", "stream-one"):
                continue
            # Explicit consent (xhttp_packet=1 in the conversion
            # link, or the page checkbox stored on the short
            # link): rewrite the mode and say so in the name.
            # Without consent the mode stays and the name carries
            # the warning instead.
            if xhttp_packet:
                xh["mode"] = "packet-up"
                # Packet-up appends the session id after the
                # path, so a query string or a /proxyip= segment
                # in it breaks session routing (cmwkus, measured
                # 2026-12-13): strip both, empty becomes "/".
                if xh.get("path"):
                    import re as _re
                    p = str(xh["path"]).split("?")[0]
                    p = _re.sub(r"/proxyip=[^/]*", "", p)
                    xh["path"] = p or "/"
                if (n.get("name")
                        and not str(n["name"]).endswith(packet_mark)):
                    n["name"] = str(n["name"]) + packet_mark
            elif (n.get("name")
                    and not str(n["name"]).endswith(mark)):
                n["name"] = str(n["name"]) + mark
        return nodes
    for n in nodes:
        if str(n.get("network") or "").lower() != "xhttp":
            continue
        xh = n.get("xhttp-opts") or {}
        ws = {}
        if xh.get("path"):
            ws["path"] = xh["path"]
        if xh.get("host"):
            ws["headers"] = {"Host": xh["host"]}
        n["network"] = "ws"
        if ws:
            n["ws-opts"] = ws
        else:
            n.pop("ws-opts", None)
        n.pop("xhttp-opts", None)
        n.pop("alpn", None)
        mark = "（xhttp降级WS）"
        if n.get("name") and not str(n["name"]).endswith(mark):
            n["name"] = str(n["name"]) + mark
    return nodes


def _apply_tls_uri(node, q):
    sec = (q.get("security") or ["none"])[0].lower()
    if sec == "reality":
        node["tls"] = True
        ro = {}
        if q.get("pbk"):
            ro["public-key"] = q["pbk"][0]
        if q.get("sid"):
            ro["short-id"] = q["sid"][0]
        node["reality-opts"] = ro
    elif sec == "tls":
        node["tls"] = True
    sni = (q.get("sni") or q.get("peer") or [None])[0]
    if sni:
        node["servername"] = sni
    if q.get("fp"):
        node["client-fingerprint"] = q["fp"][0]
    if q.get("flow"):
        node["flow"] = q["flow"][0]
    if q.get("allowInsecure") and q["allowInsecure"][0] in ("1", "true"):
        node["skip-cert-verify"] = True



# ------------------------------------------- WireGuard / WARP / MASQUE
# Internal node shape is the Mihomo form (type: wireguard with
# private-key/public-key/ip/ipv6/allowed-ips/reserved/mtu), plus
# two internal-only fields clash_emit strips: _addresses (CIDR
# list, for sing-box endpoints) and _dns. MASQUE nodes keep the
# Mihomo type: masque shape; sing-box has no MASQUE in a stable
# release yet (1.15.0 alpha/beta), so they only emit to Mihomo.
def _wg_reserved(v):
    if isinstance(v, (list, tuple)):
        try:
            a = [int(x) for x in v]
        except (TypeError, ValueError):
            return None
        return a if len(a) == 3 and all(0 <= x <= 255 for x in a) else None
    t = str(v or "").strip()
    if not t:
        return None
    if re.fullmatch(r"\d+\s*[,/]\s*\d+\s*[,/]\s*\d+", t):
        return _wg_reserved(re.split(r"[,/]", t))
    try:
        b = _b64d(t)
        if len(b) == 3:
            return list(b)
    except Exception:
        pass
    return None


def _wg_peers_of(node):
    raw = node.get("peers") if isinstance(node.get("peers"), list) \
        and node["peers"] else [node]
    peers = []
    for pr in raw:
        peer = {"server": pr.get("server"),
                "port": int(pr.get("port") or 51820),
                "public-key": pr.get("public-key") or ""}
        psk = pr.get("pre-shared-key") or pr.get("presharedkey")
        if psk:
            peer["pre-shared-key"] = psk
        allowed = pr.get("allowed-ips") or node.get("allowed-ips")
        peer["allowed-ips"] = [str(x) for x in allowed] \
            if isinstance(allowed, list) and allowed else \
            ["0.0.0.0/0"] + (["::/0"] if node.get("ipv6") else [])
        res = _wg_reserved(pr.get("reserved", node.get("reserved")))
        if res:
            peer["reserved"] = res
        try:
            ka = int(pr.get("persistent-keepalive")
                     or node.get("persistent-keepalive") or 0)
        except (TypeError, ValueError):
            ka = 0
        if ka > 0:
            peer["persistent-keepalive"] = ka
        peers.append(peer)
    return peers


def _wg_normalize(node):
    t = str(node.get("type") or "").lower()
    if t == "masque":
        node.setdefault("udp", True)
        if node.get("mtu") is not None:
            try:
                node["mtu"] = int(node["mtu"])
            except (TypeError, ValueError):
                node["mtu"] = 1280
        return node
    if t != "wireguard":
        return node
    node.setdefault("udp", True)
    if not node.get("_addresses"):
        addrs = []
        if node.get("ip"):
            v = str(node["ip"])
            addrs.append(v if "/" in v else v + "/32")
        if node.get("ipv6"):
            v = str(node["ipv6"])
            addrs.append(v if "/" in v else v + "/128")
        if addrs:
            node["_addresses"] = addrs
    if node.get("ip"):
        node["ip"] = str(node["ip"]).split("/")[0]
    if node.get("ipv6"):
        node["ipv6"] = str(node["ipv6"]).split("/")[0]
    for a in node.get("_addresses") or []:
        if ":" in a and not node.get("ipv6"):
            node["ipv6"] = a.split("/")[0]
        if ":" not in a and not node.get("ip"):
            node["ip"] = a.split("/")[0]
    dns = node.get("_dns") or node.get("dns")
    if isinstance(dns, list) and dns:
        node["_dns"] = [str(x) for x in dns]
        node["dns"] = node["_dns"]
        node.setdefault("remote-dns-resolve", True)
    peers = _wg_peers_of(node)
    node["peers"] = peers
    first = peers[0]
    node["server"] = first["server"]
    node["port"] = first["port"]
    node["public-key"] = first["public-key"]
    if first.get("pre-shared-key"):
        node["pre-shared-key"] = first["pre-shared-key"]
    node["allowed-ips"] = first["allowed-ips"]
    if first.get("reserved"):
        node["reserved"] = first["reserved"]
    else:
        node.pop("reserved", None)
    if first.get("persistent-keepalive"):
        node["persistent-keepalive"] = first["persistent-keepalive"]
    if node.get("mtu") is not None:
        try:
            node["mtu"] = int(node["mtu"])
        except (TypeError, ValueError):
            node["mtu"] = 1280
    return node


def _parse_wg_conf(text, name_hint=None):
    """Whole wg-quick / wgcf .conf text -> one node per [Peer].

    WARP profiles from wgcf carry no Reserved (it lives in the
    register API's client_id); a nonstandard Reserved line is
    honored when present, absence stays absence.
    """
    iface = {"Address": [], "DNS": []}
    peers = []
    cur = None
    for raw_line in str(text).splitlines():
        line = raw_line.strip()
        if not line or line[0] in "#;":
            continue
        m = re.fullmatch(r"\[([^\]]+)\]", line)
        if m:
            name = m.group(1).strip().lower()
            if name == "peer":
                cur = {}
                peers.append(cur)
            elif name == "interface":
                cur = iface
            else:
                cur = None
            continue
        if cur is None or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip()
        if cur is iface and key in ("Address", "DNS"):
            iface[key] += [x.strip() for x in val.split(",") if x.strip()]
        elif cur is iface:
            iface[key] = val
        elif key == "AllowedIPs":
            cur["AllowedIPs"] = cur.get("AllowedIPs", []) + \
                [x.strip() for x in val.split(",") if x.strip()]
        else:
            cur[key] = val
    if not iface.get("PrivateKey") or not peers:
        return []
    out = []
    for pr in peers:
        if not pr.get("PublicKey") or not pr.get("Endpoint"):
            continue
        host, port = pr["Endpoint"], 51820
        m6 = re.fullmatch(r"\[(.+)\]:(\d+)", pr["Endpoint"])
        m4 = re.fullmatch(r"(.+):(\d+)", pr["Endpoint"])
        if m6:
            host, port = m6.group(1), int(m6.group(2))
        elif m4:
            host, port = m4.group(1), int(m4.group(2))
        warp = host.lower().endswith("cloudflareclient.com")
        node = {"name": name_hint or ("WARP" if warp else "WireGuard"),
                "type": "wireguard", "server": host, "port": port,
                "private-key": iface["PrivateKey"],
                "public-key": pr["PublicKey"],
                "_addresses": iface["Address"]}
        if pr.get("PresharedKey"):
            node["pre-shared-key"] = pr["PresharedKey"]
        if pr.get("AllowedIPs"):
            node["allowed-ips"] = pr["AllowedIPs"]
        res = _wg_reserved(pr.get("Reserved") or iface.get("Reserved"))
        if res:
            node["reserved"] = res
        if iface.get("MTU"):
            try:
                node["mtu"] = int(iface["MTU"])
            except ValueError:
                pass
        if iface["DNS"]:
            node["_dns"] = iface["DNS"]
        try:
            ka = int(pr.get("PersistentKeepalive") or 0)
        except ValueError:
            ka = 0
        if ka > 0:
            node["persistent-keepalive"] = ka
        out.append(_wg_normalize(node))
    return out


def _pem_b64(v):
    t = re.sub(r"-----BEGIN [^-]+-----", "", str(v or ""))
    t = re.sub(r"-----END [^-]+-----", "", t)
    return re.sub(r"\s+", "", t)


def _der_children(der):
    """Children of a DER SEQUENCE as (tag, content) pairs."""
    def read_tlv(buf, off):
        tag = buf[off]
        length = buf[off + 1]
        head = 2
        if length & 0x80:
            n = length & 0x7F
            length = int.from_bytes(buf[off + 2:off + 2 + n], "big")
            head = 2 + n
        return tag, buf[off + head:off + head + length], \
            off + head + length
    if not der or der[0] != 0x30:
        return None
    content = read_tlv(der, 0)[1]
    out, off = [], 0
    while off < len(content):
        tag, body, off = read_tlv(content, off)
        out.append((tag, body))
    return out


def _der_tlv(tag, content):
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    return bytes([tag, 0x81, len(content)]) + content


def _ec_private_key_b64(v):
    """Mihomo wants base64 SEC1 DER with the curve OID present.

    A PKCS#8 wrapper is unwrapped; the SEC1 form inside it omits
    the curve OID and Mihomo's x509.ParseECPrivateKey rejects
    that ("unknown elliptic curve"), so the prime256v1 OID is
    re-inserted as the [0] parameters element when missing.
    """
    t = _pem_b64(v)
    try:
        der = _b64d(t)
        kids = _der_children(der)
        if kids and len(kids) >= 3 and kids[1][0] == 0x30 \
                and kids[2][0] == 0x04:
            der = kids[2][1]
            kids = _der_children(der)
        if kids and len(kids) >= 2 and kids[1][0] == 0x04 \
                and all(tag != 0xA0 for tag, _ in kids):
            oid = bytes([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE,
                         0x3D, 0x03, 0x01, 0x07])
            parts = []
            for i, (tag, body) in enumerate(kids):
                parts.append(_der_tlv(tag, body))
                if i == 1:
                    parts.append(_der_tlv(0xA0, oid))
            der = _der_tlv(0x30, b"".join(parts))
        return base64.b64encode(der).decode()
    except Exception:
        return t


def _parse_warp_masque_account(doc):
    """WARP MASQUE account JSON -> one Mihomo masque node.

    Account fields (license/id/access_token) never enter the
    product; only connection fields are carried over. The main
    endpoint wins; endpoint_h2_* is the HTTP/2 fallback and is
    used (network: h2) only when no main endpoint is present.
    """
    if not isinstance(doc, dict) or not doc.get("private_key") \
            or not (doc.get("endpoint_pub_key")
                    or doc.get("endpoint_v4")):
        return None
    server = str(doc.get("endpoint_v4")
                 or doc.get("endpoint_v6") or "").strip()
    network = None
    if not server:
        server = str(doc.get("endpoint_h2_v4")
                     or doc.get("endpoint_h2_v6") or "").strip()
        if server:
            network = "h2"
    if not server or not doc.get("endpoint_pub_key"):
        return None
    try:
        port = int(doc.get("port") or doc.get("endpoint_port")
                   or 443)
    except (TypeError, ValueError):
        port = 443
    m6 = re.fullmatch(r"\[(.+)\]:(\d+)", server)
    m4 = re.fullmatch(r"([^:]+):(\d+)", server)
    if m6:
        server, port = m6.group(1), int(m6.group(2))
    elif m4:
        server, port = m4.group(1), int(m4.group(2))
    node = {"name": "WARP MASQUE", "type": "masque",
            "server": server, "port": port,
            "private-key": _ec_private_key_b64(doc["private_key"]),
            "public-key": _pem_b64(doc["endpoint_pub_key"]),
            "udp": True}
    try:
        node["mtu"] = int(doc.get("mtu") or 1280)
    except (TypeError, ValueError):
        node["mtu"] = 1280
    if network:
        node["network"] = network
    if doc.get("ipv4"):
        v = str(doc["ipv4"]).strip()
        node["ip"] = v if "/" in v else v + "/32"
    if doc.get("ipv6"):
        v = str(doc["ipv6"]).strip()
        node["ipv6"] = v if "/" in v else v + "/128"
    return _wg_normalize(node)


def parse_uri(line):
    line = line.strip()
    if "://" not in line:
        return None
    scheme, rest = line.split("://", 1)
    scheme = scheme.lower()
    try:
        if scheme == "vmess":
            doc = json.loads(_b64d(rest.split("#")[0]))
            node = {"name": doc.get("ps") or "vmess", "type": "vmess",
                    "server": doc.get("add"), "port": int(doc.get("port") or 443),
                    "uuid": doc.get("id"), "alterId": int(doc.get("aid") or 0),
                    "cipher": doc.get("scy") or "auto",
                    "network": (doc.get("net") or "tcp").lower()}
            if doc.get("tls") == "tls":
                node["tls"] = True
            if doc.get("sni"):
                node["servername"] = doc["sni"]
            if node["network"] == "ws":
                ws = {}
                if doc.get("path"):
                    ws["path"] = doc["path"]
                if doc.get("host"):
                    ws["headers"] = {"Host": doc["host"]}
                if ws:
                    node["ws-opts"] = ws
            elif node["network"] == "grpc" and doc.get("path"):
                node["grpc-opts"] = {"grpc-service-name": doc["path"]}
            return node
        u = urllib.parse.urlparse(line)
        host, port = u.hostname, u.port
        name = _unq(u.fragment) or scheme
        q = urllib.parse.parse_qs(u.query)
        if scheme == "vless":
            node = {"name": name, "type": "vless", "server": host,
                    "port": port or 443, "uuid": _unq(u.username or "")}
            _apply_tls_uri(node, q)
            _apply_transport(node, q)
            return node
        if scheme == "trojan":
            node = {"name": name, "type": "trojan", "server": host,
                    "port": port or 443, "password": _unq(u.username or ""),
                    "tls": True}
            _apply_tls_uri(node, q)
            _apply_transport(node, q)
            return node
        if scheme == "ss":
            if u.username and u.hostname:
                ui = u.username
                try:
                    dec = _b64d(_unq(ui)).decode()
                except Exception:
                    dec = _unq(ui)
                method, _, pwd = dec.partition(":")
                node = {"name": name, "type": "ss", "server": host,
                        "port": port or 8388, "cipher": method, "password": pwd}
            else:
                doc = _b64d(rest.split("#")[0]).decode()
                cred, _, addr = doc.rpartition("@")
                method, _, pwd = cred.partition(":")
                h, _, p = addr.rpartition(":")
                node = {"name": name, "type": "ss", "server": h,
                        "port": int(p or 8388), "cipher": method, "password": pwd}
            return node
        if scheme in ("hysteria2", "hy2"):
            node = {"name": name, "type": "hysteria2", "server": host,
                    "port": port or 443,
                    "password": _unq(u.username or "")}
            if q.get("sni"):
                node["sni"] = q["sni"][0]
            if q.get("obfs"):
                node["obfs"] = q["obfs"][0]
            if q.get("obfs-password"):
                node["obfs-password"] = q["obfs-password"][0]
            if q.get("insecure") and q["insecure"][0] in ("1", "true"):
                node["skip-cert-verify"] = True
            return node
        if scheme == "tuic":
            user = _unq(u.username or "")
            uuid, _, pwd = user.partition(":")
            node = {"name": name, "type": "tuic", "server": host,
                    "port": port or 443, "uuid": uuid, "password": pwd}
            if q.get("sni"):
                node["sni"] = q["sni"][0]
            if q.get("alpn"):
                node["alpn"] = [q["alpn"][0]]
            if q.get("congestion_control"):
                node["congestion-controller"] = q["congestion_control"][0]
            if q.get("udp_relay_mode"):
                node["udp-relay-mode"] = q["udp_relay_mode"][0]
            return node
        if scheme == "anytls":
            node = {"name": name, "type": "anytls", "server": host,
                    "port": port or 443, "password": _unq(u.username or ""),
                    "tls": True}
            if q.get("sni"):
                node["servername"] = q["sni"][0]
            return node
        if scheme == "snell":
            # snell://psk@host:port?version=6&userkey=<ClientID>&udp=1
            # Mihomo v1.19.35: userkey is the v6 per-user ClientID.
            def q1(key):
                vs = q.get(key)
                return vs[0] if vs else None
            node = {"name": name, "type": "snell", "server": host,
                    "port": port or 443,
                    "psk": q1("psk") or _unq(u.username or "")}
            if q1("version"):
                try:
                    node["version"] = int(q1("version"))
                except ValueError:
                    pass
            uk = q1("userkey") or q1("userKey") or q1("user-key")
            if uk:
                node["userkey"] = uk
            if q1("udp") in ("1", "true"):
                node["udp"] = True
            if q1("reuse") in ("1", "true"):
                node["reuse"] = True
            if q1("mode"):
                node["mode"] = q1("mode")
            if q1("obfs"):
                node["obfs-opts"] = {"mode": q1("obfs")}
                if q1("obfs-host"):
                    node["obfs-opts"]["host"] = q1("obfs-host")
            return node
        gost_flags = {
            "gost-relay": {}, "relay": {},
            "relay+tls": {"tls": True}, "relay+ws": {"ws": True},
            "relay+wss": {"ws": True, "tls": True},
            "relay+mws": {"ws": True, "mux": True},
            "relay+mwss": {"ws": True, "mux": True, "tls": True},
            "relay+mtls": {"mux": True, "tls": True},
        }.get(scheme)
        if gost_flags is not None:
            # gost-relay://user:pass@host:port?ws=1&path=/ws&mux=1
            # (GOST relay+<transport> spellings map to same flags).
            def q1(key):
                vs = q.get(key)
                return vs[0] if vs else None

            def flag(key, dflt):
                v = q1(key)
                return dflt if v is None else v.lower() in ("1", "true")
            node = {"name": name, "type": "gost-relay", "server": host,
                    "port": port or 443}
            if u.username:
                node["username"] = _unq(u.username)
            if u.password:
                node["password"] = _unq(u.password)
            if flag("forward", False):
                node["forward"] = True
            if flag("udp", False):
                node["udp"] = True
            if flag("tls", bool(gost_flags.get("tls"))):
                node["tls"] = True
            if flag("mux", bool(gost_flags.get("mux"))):
                node["mux"] = True
            wspath, wshost = q1("path"), q1("host")
            if flag("ws", bool(gost_flags.get("ws"))
                    or bool(wspath or wshost)):
                node["ws"] = True
                ws = {}
                if wspath:
                    ws["path"] = wspath
                if wshost:
                    ws["headers"] = {"Host": wshost}
                if ws:
                    node["ws-opts"] = ws
            if q1("sni"):
                node["sni"] = q1("sni")
            fp = q1("fp") or q1("client-fingerprint")
            if fp:
                node["client-fingerprint"] = fp
            if (q1("insecure") or q1("allowInsecure")) in ("1", "true"):
                node["skip-cert-verify"] = True
            return node
        if scheme in ("wireguard", "wg"):
            # Community share-link form (no formal spec): private
            # key in userinfo, publickey/address/reserved/mtu/dns/
            # presharedkey/keepalive in the query. A second form
            # carries the whole .conf base64-encoded (Amnezia-style);
            # tell them apart by the absence of "@" and "?".
            bare = rest.split("#")[0]
            if "@" not in bare and "?" not in bare:
                conf_nodes = _parse_wg_conf(
                    _b64d(bare).decode("utf-8", "replace"),
                    name if name != scheme else None)
                if not conf_nodes:
                    return None
                node = conf_nodes[0]
                if len(conf_nodes) > 1:
                    node["peers"] = [p for n in conf_nodes
                                     for p in _wg_peers_of(n)]
                    _wg_normalize(node)
                return node
            qn = {}
            for k, vs in q.items():
                qn[re.sub(r"[-_]", "", k.lower())] = vs[0] if vs else ""

            def qv(*keys):
                for k in keys:
                    if qn.get(k):
                        return qn[k]
                return ""
            priv = _unq(u.username or "") or qv("privatekey", "secretkey")
            pub = qv("publickey", "peerpublickey")
            if not priv or not pub or not host:
                return None
            addrs = [x.strip() for x in
                     qv("address", "addresses", "localaddress").split(",")
                     if x.strip()]
            if qv("ip"):
                v = qv("ip")
                addrs.append(v if "/" in v else v + "/32")
            if qv("ipv6"):
                v = qv("ipv6")
                addrs.append(v if "/" in v else v + "/128")
            warp = host.lower().endswith("cloudflareclient.com")
            node = {"name": name if name != scheme
                    else ("WARP" if warp else "WireGuard"),
                    "type": "wireguard", "server": host,
                    "port": port or 51820, "private-key": priv,
                    "public-key": pub, "_addresses": addrs}
            if qv("presharedkey"):
                node["pre-shared-key"] = qv("presharedkey")
            allowed = [x.strip() for x in qv("allowedips").split(",")
                       if x.strip()]
            if allowed:
                node["allowed-ips"] = allowed
            res = _wg_reserved(qv("reserved"))
            if res:
                node["reserved"] = res
            if qv("mtu").isdigit():
                node["mtu"] = int(qv("mtu"))
            dns = [x.strip() for x in qv("dns").split(",") if x.strip()]
            if dns:
                node["_dns"] = dns
            ka = qv("keepalive", "persistentkeepalive")
            if ka.isdigit() and int(ka) > 0:
                node["persistent-keepalive"] = int(ka)
            return _wg_normalize(node)
        if scheme in ("http", "https"):
            # HTTP(S) proxy endpoints are handed out as bare links
            # (https://host:port, optional userinfo and #name). Only
            # the strict endpoint shape counts: explicit port, no
            # path, no query — anything else with these schemes is
            # a subscription URL, not a node.
            if not host or not port or u.path not in ("", "/") or u.query:
                return None
            node = {"name": name if name != scheme else f"{scheme}-{port}",
                    "type": "http", "server": host, "port": port}
            if u.username:
                node["username"] = _unq(u.username)
            if u.password:
                node["password"] = _unq(u.password)
            if scheme == "https":
                node["tls"] = True
            return node
    except Exception:
        return None
    return None


# ------------------------------------------------- sing-box outbound -> node
def sb_to_node(o):
    t = o.get("type")
    if t == "wireguard":
        # sing-box endpoint form (peers[]) and the legacy outbound
        # form (peer_public_key) both land on the Mihomo shape.
        node = {"name": o.get("tag") or "WireGuard",
                "type": "wireguard",
                "private-key": o.get("private_key") or "",
                "_addresses": o.get("address")
                or o.get("local_address") or []}
        if o.get("mtu"):
            node["mtu"] = o["mtu"]
        if isinstance(o.get("peers"), list) and o["peers"]:
            peers = []
            for pr in o["peers"]:
                peer = {"server": pr.get("address"),
                        "port": pr.get("port") or 51820,
                        "public-key": pr.get("public_key") or "",
                        "allowed-ips": pr.get("allowed_ips") or []}
                if pr.get("pre_shared_key"):
                    peer["pre-shared-key"] = pr["pre_shared_key"]
                if pr.get("reserved"):
                    peer["reserved"] = pr["reserved"]
                if pr.get("persistent_keepalive_interval"):
                    peer["persistent-keepalive"] = \
                        pr["persistent_keepalive_interval"]
                peers.append(peer)
            node["peers"] = peers
        else:
            node["server"] = o.get("server")
            node["port"] = o.get("server_port") or 51820
            node["public-key"] = o.get("peer_public_key") or ""
            if o.get("pre_shared_key"):
                node["pre-shared-key"] = o["pre_shared_key"]
            if o.get("reserved"):
                node["reserved"] = o["reserved"]
        return _wg_normalize(node)
    node = {"name": o.get("tag"), "type": t, "server": o.get("server"),
            "port": o.get("server_port")}
    tls = o.get("tls") or {}
    if tls.get("enabled"):
        node["tls"] = True
        if tls.get("server_name"):
            node["servername"] = tls["server_name"]
        if tls.get("insecure"):
            node["skip-cert-verify"] = True
        if tls.get("utls", {}).get("fingerprint"):
            node["client-fingerprint"] = tls["utls"]["fingerprint"]
        if tls.get("reality", {}).get("enabled"):
            node["reality-opts"] = {
                "public-key": tls["reality"].get("public_key", ""),
                "short-id": tls["reality"].get("short_id", "")}
    tr = o.get("transport") or {}
    if tr.get("type") == "ws":
        node["network"] = "ws"
        ws = {}
        if tr.get("path"):
            ws["path"] = tr["path"]
        host = (tr.get("headers") or {}).get("Host")
        if host:
            ws["headers"] = {"Host": host}
        if ws:
            node["ws-opts"] = ws
    elif tr.get("type") == "grpc":
        node["network"] = "grpc"
        if tr.get("service_name"):
            node["grpc-opts"] = {"grpc-service-name": tr["service_name"]}
    if t in ("vless", "vmess", "tuic"):
        node["uuid"] = o.get("uuid")
    if t == "vless":
        if o.get("flow"):
            node["flow"] = o["flow"]
    if t == "vmess":
        node["alterId"] = o.get("alter_id") or 0
        node["cipher"] = o.get("security") or "auto"
    if t in ("trojan", "anytls"):
        node["password"] = o.get("password")
    if t == "shadowsocks":
        node["type"] = "ss"
        node["cipher"] = o.get("method")
        node["password"] = o.get("password")
    if t == "tuic":
        node["password"] = o.get("password")
        if o.get("congestion_control"):
            node["congestion-controller"] = o["congestion_control"]
        if o.get("udp_relay_mode"):
            node["udp-relay-mode"] = o["udp_relay_mode"]
    if t == "hysteria2":
        node["password"] = o.get("password") or o.get("auth")
        if o.get("obfs", {}).get("password"):
            node["obfs"] = o["obfs"].get("type") or "salamander"
            node["obfs-password"] = o["obfs"]["password"]
    return node


# ---------------------------------------------------------------- gathering
def _classify_text(text, depth=0):
    """Return a list of node dicts from raw subscription content."""
    text = text.strip()
    if not text:
        return []
    if re.search(r"\[interface\]", text, re.I) and \
            re.search(r"privatekey\s*=", text, re.I):
        conf_nodes = _parse_wg_conf(text)
        if conf_nodes:
            return conf_nodes
    if text.startswith("{"):
        try:
            doc = json.loads(text)
            masque_node = _parse_warp_masque_account(doc)
            if masque_node:
                return [masque_node]
            if isinstance(doc, dict) and (doc.get("outbounds")
                                          or doc.get("endpoints")):
                leaves = [o for o in doc.get("outbounds") or []
                          if o.get("type")
                          not in GROUP_TYPES | BUILTIN_TYPES
                          and o.get("server")]
                eps = [o for o in doc.get("endpoints") or []
                       if o.get("type") == "wireguard"]
                nodes = [sb_to_node(o) for o in leaves + eps]
                if nodes:
                    return nodes
        except Exception:
            pass
    try:
        import yaml
        doc = yaml.safe_load(text)
        if isinstance(doc, dict) and doc.get("proxies"):
            return [p for p in doc["proxies"] if isinstance(p, dict)]
        if isinstance(doc, dict) and doc.get("proxy-providers") and depth < 2:
            # Full Mihomo configs often carry nodes only via providers:
            # resolve each provider URL and gather its nodes instead.
            nodes = []
            for pv in (doc["proxy-providers"] or {}).values():
                url = (pv or {}).get("url")
                if url:
                    nodes += _nodes_from_url(url, depth + 1)
            if nodes:
                return nodes
    except Exception:
        pass
    try:
        decoded = _b64d(text).decode("utf-8", "replace")
        if "://" in decoded or "proxies:" in decoded or \
                re.search(r"\[interface\]", decoded, re.I):
            inner = _classify_text(decoded, depth)
            if inner:
                return inner
    except Exception:
        pass
    return [n for n in (parse_uri(l) for l in text.splitlines()) if n]


# Subscription fetches are capped and briefly cached: a client
# polling its subscription must not amplify into repeated outbound
# requests against the source, and an oversized response must not
# be read whole into memory.
_FETCH_MAX_BYTES = 8 * 1024 * 1024
_FETCH_CACHE = {}
_FETCH_CACHE_S = 60


def _fetch(url, ua):
    key = (ua, url)
    hit = _FETCH_CACHE.get(key)
    if hit and time.time() - hit[0] < _FETCH_CACHE_S:
        return hit[1]
    req = urllib.request.Request(url, headers={"User-Agent": ua})
    with urllib.request.urlopen(req, timeout=20) as r:
        body = r.read(_FETCH_MAX_BYTES + 1)
        if len(body) > _FETCH_MAX_BYTES:
            raise ValueError("response too large")
        value = (body.decode("utf-8", "replace"),
                 r.headers.get("subscription-userinfo"))
    if len(_FETCH_CACHE) > 200:
        _FETCH_CACHE.clear()
    _FETCH_CACHE[key] = (time.time(), value)
    return value


def _fetch_nodes(url, sink=None):
    return _nodes_from_url(url, 0, sink)


def _nodes_from_url(url, depth, sink=None):
    # Aggregators serve different renditions per UA: a Mihomo client UA
    # gets the full Clash YAML (incl. ECH options); a browser UA gets a
    # reduced format. Try the client UA first, browser UA as fallback.
    for ua in ("clash-verge/2.2.3",
               "sing-box/1.15.0", BROWSER_UA):
        try:
            text, ui = _fetch(url, ua)
            found = _classify_text(text, depth)
            if found:
                # The rendition actually used donates its counters.
                _ui_accumulate(sink, ui)
                return found
        except Exception:
            continue
    return []


def gather(items, sink=None):
    nodes, seen = [], {}
    for item in items.split("|")[:50]:
        item = item.strip()
        if not item:
            continue
        if "\n" in item:
            # A whole pasted document (Clash YAML, sing-box JSON):
            # classify it like fetched subscription content.
            found = _classify_text(item)
        elif item.startswith(("http://", "https://")):
            pn = parse_uri(item)
            found = [pn] if pn else _fetch_nodes(item, sink)
        else:
            n = parse_uri(item)
            if n:
                found = [n]
            elif "://" not in item:
                # Pasted subscription content rather than a link —
                # most often the base64 block a provider hands out
                # as a .txt; classify it like fetched content.
                found = _classify_text(item)
            else:
                found = []
        for n in found:
            if not n.get("server") or not n.get("type"):
                continue
            n = _wg_normalize(n)
            if any(isinstance(n.get(k), str)
                   and n[k].strip().lower() in ("none", "null")
                   for k in ("username", "password")):
                n = dict(n)
                for k in ("username", "password"):
                    if isinstance(n.get(k), str) and \
                            n[k].strip().lower() in ("none", "null"):
                        del n[k]
            name = str(n.get("name") or n["type"])
            if name in seen:
                seen[name] += 1
                name = f"{name}-{seen[name]}"
                n = dict(n)
                n["name"] = name
            else:
                seen[name] = 1
            nodes.append(n)
    return nodes


# ------------------------------------------------------------- node -> emit
def _tls_sb(node):
    tls = {"enabled": True}
    sni = node.get("servername") or node.get("sni")
    if sni:
        tls["server_name"] = sni
    if node.get("skip-cert-verify"):
        tls["insecure"] = True
    if node.get("client-fingerprint"):
        tls["utls"] = {"enabled": True,
                       "fingerprint": node["client-fingerprint"]}
    ro = node.get("reality-opts") or {}
    if ro:
        tls["reality"] = {"enabled": True,
                          "public_key": ro.get("public-key", ""),
                          "short_id": ro.get("short-id", "")}
    eo = node.get("ech-opts") or {}
    if eo.get("enable") and eo.get("query-server-name"):
        tls["ech"] = {"enabled": True,
                      "query_server_name": eo["query-server-name"]}
    return tls


def _transport_sb(node):
    net = (node.get("network") or "tcp").lower()
    if net == "ws":
        ws = node.get("ws-opts") or {}
        tr = {"type": "ws", "path": ws.get("path") or "/"}
        host = (ws.get("headers") or {}).get("Host")
        if host:
            tr["headers"] = {"Host": host}
        return tr
    if net == "grpc":
        return {"type": "grpc",
                "service_name": (node.get("grpc-opts") or {}).get(
                    "grpc-service-name", "")}
    return None


def sb_emit(node):
    t = (node.get("type") or "").lower()
    if t == "wireguard":
        # sing-box carries WireGuard as a top-level endpoint, not
        # an outbound; assemblers split endpoints into
        # cfg["endpoints"] (groups still reference the tag).
        peers = []
        for pr in _wg_peers_of(node):
            peer = {"address": pr["server"], "port": pr["port"],
                    "public_key": pr["public-key"],
                    "allowed_ips": pr["allowed-ips"]}
            if pr.get("pre-shared-key"):
                peer["pre_shared_key"] = pr["pre-shared-key"]
            if pr.get("reserved"):
                peer["reserved"] = pr["reserved"]
            if pr.get("persistent-keepalive"):
                peer["persistent_keepalive_interval"] = \
                    pr["persistent-keepalive"]
            peers.append(peer)
        ep = {"type": "wireguard",
              "tag": str(node.get("name") or t),
              "address": node.get("_addresses") or
              ([node["ip"] + "/32"] if node.get("ip")
               else ["172.16.0.2/32"]) +
              ([node["ipv6"] + "/128"] if node.get("ipv6") else []),
              "private_key": node.get("private-key") or "",
              "peers": peers}
        if node.get("mtu"):
            ep["mtu"] = node["mtu"]
        return ep
    ob = {"type": t, "tag": str(node.get("name") or t),
          "server": node.get("server"), "server_port": int(node.get("port") or 443),
          # sing-box 1.12 migration: replaces the legacy outbound DNS rule.
          # The skeleton/overlay DNS vocabulary names the CN
          # resolver dns-cn; dns_resolver exists in no emitted
          # config and dangled on the plain and fallback paths.
          "domain_resolver": "dns-cn"}
    if t == "shadowsocks" or t == "ss":
        ob["type"] = "shadowsocks"
        ob["method"] = node.get("cipher") or "aes-256-gcm"
        ob["password"] = node.get("password") or ""
    elif t == "vless":
        ob["uuid"] = node.get("uuid") or ""
        if node.get("flow"):
            ob["flow"] = node["flow"]
        if node.get("tls") or node.get("reality-opts"):
            ob["tls"] = _tls_sb(node)
        tr = _transport_sb(node)
        if tr:
            ob["transport"] = tr
    elif t == "vmess":
        ob["uuid"] = node.get("uuid") or ""
        ob["alter_id"] = int(node.get("alterId") or 0)
        ob["security"] = node.get("cipher") or "auto"
        if node.get("tls") or node.get("reality-opts"):
            ob["tls"] = _tls_sb(node)
        tr = _transport_sb(node)
        if tr:
            ob["transport"] = tr
    elif t == "trojan":
        ob["password"] = node.get("password") or ""
        ob["tls"] = _tls_sb(node)
        tr = _transport_sb(node)
        if tr:
            ob["transport"] = tr
    elif t == "tuic":
        ob["uuid"] = node.get("uuid") or ""
        ob["password"] = node.get("password") or ""
        if node.get("congestion-controller"):
            ob["congestion_control"] = node["congestion-controller"]
        if node.get("udp-relay-mode"):
            ob["udp_relay_mode"] = node["udp-relay-mode"]
        tls = {"enabled": True}
        if node.get("sni"):
            tls["server_name"] = node["sni"]
        if node.get("alpn"):
            tls["alpn"] = node["alpn"]
        if node.get("skip-cert-verify"):
            tls["insecure"] = True
        ob["tls"] = tls
    elif t in ("hysteria2", "hy2"):
        ob["type"] = "hysteria2"
        ob["password"] = node.get("password") or ""
        if node.get("obfs"):
            ob["obfs"] = {"type": node["obfs"],
                          "password": node.get("obfs-password") or ""}
        tls = {"enabled": True}
        if node.get("sni"):
            tls["server_name"] = node["sni"]
        if node.get("skip-cert-verify"):
            tls["insecure"] = True
        ob["tls"] = tls
    elif t == "anytls":
        ob["password"] = node.get("password") or ""
        ob["tls"] = _tls_sb(node)
    elif t == "http":
        if node.get("username"):
            ob["username"] = node["username"]
        if node.get("password"):
            ob["password"] = node["password"]
        if node.get("tls"):
            ob["tls"] = _tls_sb(node)
    else:
        raise ValueError(f"unsupported node type for sing-box: {t}")
    return ob


def clash_emit(node):
    p = {k: v for k, v in node.items()
         if v is not None and not k.startswith("_")}
    if (p.get("type") or "").lower() == "wireguard":
        if isinstance(p.get("peers"), list) and len(p["peers"]) > 1:
            # Multi-peer form: Mihomo ignores top-level peer fields
            # when peers[] is present; drop the mirrors.
            for k in ("server", "port", "public-key",
                      "pre-shared-key", "allowed-ips", "reserved",
                      "persistent-keepalive"):
                p.pop(k, None)
        else:
            p.pop("peers", None)
    if (p.get("type") or "").lower() == "ss" and "cipher" not in p:
        p["cipher"] = "aes-256-gcm"
    return p


# ------------------------------------------------------------- full configs
# ------------------------------------------------------- region groups
# Full plain-conversion design ported from the user's HiClash
# mihomoScript.js: the script's node filter (info nodes dropped),
# name normalization (region flag completed), reserved-name guard,
# and createRegionGroup grouping — each region that has nodes gets
# a "<名>-自动选择" url-test group plus a "<名>" select group (auto
# group first = the default, per the user's instruction); regions
# lead 默认代理; unmatched nodes collect into "其他节点"; rate /
# residential pseudo-regions join in addition to the geographic
# region. Definitions below are the script's, verbatim.
REGION_DEFS = [
    ("香港", "🇭🇰", "🇭🇰|香港|\\bHKG?\\b|hong[\\s_-]*kong"),
    ("台湾", "🇹🇼", "🇹🇼|台湾|台北|高雄|新北|桃园|新竹|\\bTWN?\\b|taiwan|taipei|hinet"),
    ("日本", "🇯🇵", "🇯🇵|日本|\\bJPN?\\b|japan|tokyo|osaka|东京|大阪"),
    ("韩国", "🇰🇷", "🇰🇷|韩国|(?:^|[^A-Za-z])KR(?:$|[^A-Za-z])|korea|seoul|首尔"),
    ("新加坡", "🇸🇬", "🇸🇬|新加坡|狮城|\\bSGP?\\b|singapore"),
    ("美国", "🇺🇸", "🇺🇸|美国|(?:^|[^A-Za-z])US(?:$|[^A-Za-z])|(?:^|[^A-Za-z])USA(?:$|[^A-Za-z])|america|united[\\s_-]*states|los[\\s_-]*angeles|洛杉矶|san[\\s_-]*jose|圣何塞|纽约|new[\\s_-]*york|芝加哥|chicago|达拉斯|dallas|西雅图|seattle|硅谷|矽谷|silicon|迈阿密|miami|凤凰城|phoenix"),
    ("英国", "🇬🇧", "🇬🇧|英国|(?:^|[^A-Za-z0-9])GB(?:$|[^A-Za-z])|united[\\s_-]*kingdom|london|伦敦"),
    ("德国", "🇩🇪", "🇩🇪|德国|(?:^|[^A-Za-z])DE(?:$|[^A-Za-z])|germany|frankfurt|法兰克福"),
    ("荷兰", "🇳🇱", "🇳🇱|荷兰|(?:^|[^A-Za-z])NL(?:$|[^A-Za-z])|nether?lands|amsterdam|阿姆斯特丹"),
    ("马来西亚", "🇲🇾", "🇲🇾|马来西亚|(?:^|[^A-Za-z])MY(?:$|[^A-Za-z])|malaysia|kuala[\\s_-]*lumpur|吉隆坡"),
    ("泰国", "🇹🇭", "🇹🇭|泰国|(?:^|[^A-Za-z])TH(?:$|[^A-Za-z])|thailand|bangkok|曼谷"),
    ("越南", "🇻🇳", "🇻🇳|越南|(?:^|[^A-Za-z])VN(?:$|[^A-Za-z])|vietnam|hanoi|河内|ho[\\s_-]*chi[\\s_-]*minh|胡志明"),
    ("菲律宾", "🇵🇭", "🇵🇭|菲律宾|(?:^|[^A-Za-z])PH(?:$|[^A-Za-z])|philippines|manila|马尼拉"),
    ("印尼", "🇮🇩", "🇮🇩|印尼|印度尼西亚|(?:^|[^A-Za-z])ID(?:$|[^A-Za-z])|indonesia|jakarta|雅加达"),
    ("印度", "🇮🇳", "🇮🇳|印度|(?:^|[^A-Za-z])IN(?:$|[^A-Za-z])|india|mumbai|孟买|delhi|德里"),
    ("澳大利亚", "🇦🇺", "🇦🇺|澳大利亚|澳洲|(?:^|[^A-Za-z])AU(?:$|[^A-Za-z])|australia|sydney|悉尼|melbourne|墨尔本"),
    ("法国", "🇫🇷", "🇫🇷|法国|(?:^|[^A-Za-z])FR(?:$|[^A-Za-z])|france|paris|巴黎"),
    ("俄罗斯", "🇷🇺", "🇷🇺|俄罗斯|(?:^|[^A-Za-z])RU(?:$|[^A-Za-z])|russia|moscow|莫斯科"),
    ("意大利", "🇮🇹", "🇮🇹|意大利|(?:^|[^A-Za-z])IT(?:$|[^A-Za-z])|\\bitaly\\b|rome|罗马"),
    ("加拿大", "🇨🇦", "🇨🇦|加拿大|(?:^|[^A-Za-z])CA(?:$|[^A-Za-z])|canada|toronto|多伦多"),
    ("阿根廷", "🇦🇷", "🇦🇷|阿根廷|(?:^|[^A-Za-z])AR(?:$|[^A-Za-z])|argentina|buenos[\\s_-]*aires|布宜诺斯艾利斯"),
    ("巴西", "🇧🇷", "🇧🇷|巴西|(?:^|[^A-Za-z])BR(?:$|[^A-Za-z])|brazil|sao[\\s_-]*paulo|圣保罗"),
    ("墨西哥", "🇲🇽", "🇲🇽|墨西哥|(?:^|[^A-Za-z])MX(?:$|[^A-Za-z])|mexico"),
    ("沙特阿拉伯", "🇸🇦", "🇸🇦|沙特阿拉伯|沙特|(?:^|[^A-Za-z])SA(?:$|[^A-Za-z])|saudi[\\s_-]*arabia"),
    ("南非", "🇿🇦", "🇿🇦|南非|(?:^|[^A-Za-z])ZA(?:$|[^A-Za-z])|south[\\s_-]*africa|johannesburg|约翰内斯堡"),
    ("土耳其", "🇹🇷", "🇹🇷|土耳其|(?:^|[^A-Za-z])TR(?:$|[^A-Za-z])|turkey|istanbul|伊斯坦布尔"),
    ("文莱", "🇧🇳", "🇧🇳|文莱|(?:^|[^A-Za-z])BN(?:$|[^A-Za-z])|brunei"),
    ("柬埔寨", "🇰🇭", "🇰🇭|柬埔寨|(?:^|[^A-Za-z])KH(?:$|[^A-Za-z])|cambodia|phnom[\\s_-]*penh|金边"),
    ("老挝", "🇱🇦", "🇱🇦|老挝|(?:^|[^A-Za-z])LA(?:$|[^A-Za-z])|\\blaos\\b|vientiane|万象"),
    ("缅甸", "🇲🇲", "🇲🇲|缅甸|(?:^|[^A-Za-z])MM(?:$|[^A-Za-z])|myanmar|yangon|仰光"),
    ("奥地利", "🇦🇹", "🇦🇹|奥地利|(?:^|[^A-Za-z])AT(?:$|[^A-Za-z])|austria|vienna|维也纳"),
    ("比利时", "🇧🇪", "🇧🇪|比利时|(?:^|[^A-Za-z])BE(?:$|[^A-Za-z])|belgium|brussels|布鲁塞尔"),
    ("保加利亚", "🇧🇬", "🇧🇬|保加利亚|(?:^|[^A-Za-z])BG(?:$|[^A-Za-z])|bulgaria|sofia|索非亚"),
    ("克罗地亚", "🇭🇷", "🇭🇷|克罗地亚|(?:^|[^A-Za-z])HR(?:$|[^A-Za-z])|croatia"),
    ("塞浦路斯", "🇨🇾", "🇨🇾|塞浦路斯|(?:^|[^A-Za-z])CY(?:$|[^A-Za-z])|cyprus"),
    ("捷克", "🇨🇿", "🇨🇿|捷克|捷克共和国|(?:^|[^A-Za-z])CZ(?:$|[^A-Za-z])|czech|prague|布拉格"),
    ("丹麦", "🇩🇰", "🇩🇰|丹麦|(?:^|[^A-Za-z])DK(?:$|[^A-Za-z])|denmark|copenhagen|哥本哈根"),
    ("爱沙尼亚", "🇪🇪", "🇪🇪|爱沙尼亚|(?:^|[^A-Za-z])EE(?:$|[^A-Za-z])|estonia"),
    ("芬兰", "🇫🇮", "🇫🇮|芬兰|(?:^|[^A-Za-z])FI(?:$|[^A-Za-z])|finland|helsinki|赫尔辛基"),
    ("希腊", "🇬🇷", "🇬🇷|希腊|(?:^|[^A-Za-z])GR(?:$|[^A-Za-z])|greece|athens|雅典"),
    ("匈牙利", "🇭🇺", "🇭🇺|匈牙利|(?:^|[^A-Za-z])HU(?:$|[^A-Za-z])|hungary|budapest|布达佩斯"),
    ("爱尔兰", "🇮🇪", "🇮🇪|爱尔兰|(?:^|[^A-Za-z])IE(?:$|[^A-Za-z])|ireland|dublin|都柏林"),
    ("拉脱维亚", "🇱🇻", "🇱🇻|拉脱维亚|(?:^|[^A-Za-z])LV(?:$|[^A-Za-z])|latvia"),
    ("立陶宛", "🇱🇹", "🇱🇹|立陶宛|(?:^|[^A-Za-z])LT(?:$|[^A-Za-z])|lithuania"),
    ("卢森堡", "🇱🇺", "🇱🇺|卢森堡|(?:^|[^A-Za-z])LU(?:$|[^A-Za-z])|luxembourg"),
    ("马耳他", "🇲🇹", "🇲🇹|马耳他|(?:^|[^A-Za-z])MT(?:$|[^A-Za-z])|malta"),
    ("波兰", "🇵🇱", "🇵🇱|波兰|(?:^|[^A-Za-z])PL(?:$|[^A-Za-z])|poland|warsaw|华沙"),
    ("葡萄牙", "🇵🇹", "🇵🇹|葡萄牙|(?:^|[^A-Za-z])PT(?:$|[^A-Za-z])|portugal|lisbon|里斯本"),
    ("罗马尼亚", "🇷🇴", "🇷🇴|罗马尼亚|(?:^|[^A-Za-z])RO(?:$|[^A-Za-z])|romania|bucharest|布加勒斯特"),
    ("斯洛伐克", "🇸🇰", "🇸🇰|斯洛伐克|(?:^|[^A-Za-z])SK(?:$|[^A-Za-z])|slovakia"),
    ("斯洛文尼亚", "🇸🇮", "🇸🇮|斯洛文尼亚|(?:^|[^A-Za-z])SI(?:$|[^A-Za-z])|slovenia"),
    ("西班牙", "🇪🇸", "🇪🇸|西班牙|(?:^|[^A-Za-z])ES(?:$|[^A-Za-z])|\\bspain\\b|madrid|马德里"),
    ("瑞典", "🇸🇪", "🇸🇪|瑞典|(?:^|[^A-Za-z])SE(?:$|[^A-Za-z])|sweden|stockholm|斯德哥尔摩"),
    ("阿尔及利亚", "🇩🇿", "🇩🇿|阿尔及利亚|(?:^|[^A-Za-z])DZ(?:$|[^A-Za-z])|algeria"),
    ("安哥拉", "🇦🇴", "🇦🇴|安哥拉|(?:^|[^A-Za-z])AO(?:$|[^A-Za-z])|angola"),
    ("贝宁", "🇧🇯", "🇧🇯|贝宁|(?:^|[^A-Za-z])BJ(?:$|[^A-Za-z])|benin"),
    ("博茨瓦纳", "🇧🇼", "🇧🇼|博茨瓦纳|(?:^|[^A-Za-z])BW(?:$|[^A-Za-z])|botswana"),
    ("布基纳法索", "🇧🇫", "🇧🇫|布基纳法索|(?:^|[^A-Za-z])BF(?:$|[^A-Za-z])|burkina[\\s_-]*faso"),
    ("布隆迪", "🇧🇮", "🇧🇮|布隆迪|(?:^|[^A-Za-z])BI(?:$|[^A-Za-z])|burundi"),
    ("佛得角", "🇨🇻", "🇨🇻|佛得角|(?:^|[^A-Za-z])CV(?:$|[^A-Za-z])|cabo[\\s_-]*verde|cape[\\s_-]*verde"),
    ("喀麦隆", "🇨🇲", "🇨🇲|喀麦隆|(?:^|[^A-Za-z])CM(?:$|[^A-Za-z])|cameroon"),
    ("中非共和国", "🇨🇫", "🇨🇫|中非共和国|中非|(?:^|[^A-Za-z])CF(?:$|[^A-Za-z])|central[\\s_-]*african"),
    ("乍得", "🇹🇩", "🇹🇩|乍得|(?:^|[^A-Za-z])TD(?:$|[^A-Za-z])|\\bchad\\b"),
    ("科摩罗", "🇰🇲", "🇰🇲|科摩罗|(?:^|[^A-Za-z])KM(?:$|[^A-Za-z])|comoros"),
    ("刚果共和国", "🇨🇬", "🇨🇬|刚果共和国|刚果（布）|(?:^|[^A-Za-z])CG(?:$|[^A-Za-z])|\\bcongo\\b"),
    ("刚果民主共和国", "🇨🇩", "🇨🇩|刚果民主共和国|刚果（金）|民主刚果|(?:^|[^A-Za-z])CD(?:$|[^A-Za-z])|dr[\\s_-]*congo|democratic[\\s_-]*republic[\\s_-]*of[\\s_-]*the[\\s_-]*congo"),
    ("科特迪瓦", "🇨🇮", "🇨🇮|科特迪瓦|象牙海岸|(?:^|[^A-Za-z])CI(?:$|[^A-Za-z])|cote[\\s_-]*d.ivoire|ivory[\\s_-]*coast"),
    ("吉布提", "🇩🇯", "🇩🇯|吉布提|(?:^|[^A-Za-z])DJ(?:$|[^A-Za-z])|djibouti"),
    ("埃及", "🇪🇬", "🇪🇬|埃及|(?:^|[^A-Za-z])EG(?:$|[^A-Za-z])|egypt|cairo|开罗"),
    ("赤道几内亚", "🇬🇶", "🇬🇶|赤道几内亚|(?:^|[^A-Za-z])GQ(?:$|[^A-Za-z])|equatorial[\\s_-]*guinea"),
    ("厄立特里亚", "🇪🇷", "🇪🇷|厄立特里亚|(?:^|[^A-Za-z])ER(?:$|[^A-Za-z])|eritrea"),
    ("斯威士兰", "🇸🇿", "🇸🇿|斯威士兰|埃斯瓦蒂尼|(?:^|[^A-Za-z])SZ(?:$|[^A-Za-z])|eswatini|swaziland"),
    ("埃塞俄比亚", "🇪🇹", "🇪🇹|埃塞俄比亚|(?:^|[^A-Za-z])ET(?:$|[^A-Za-z])|ethiopia"),
    ("加蓬", "🇬🇦", "🇬🇦|加蓬|(?:^|[^A-Za-z])GA(?:$|[^A-Za-z])|\\bgabon\\b"),
    ("冈比亚", "🇬🇲", "🇬🇲|冈比亚|(?:^|[^A-Za-z])GM(?:$|[^A-Za-z])|gambia"),
    ("加纳", "🇬🇭", "🇬🇭|加纳|(?:^|[^A-Za-z])GH(?:$|[^A-Za-z])|\\bghana\\b"),
    ("几内亚", "🇬🇳", "🇬🇳|几内亚|(?:^|[^A-Za-z])GN(?:$|[^A-Za-z])|\\bguinea\\b"),
    ("几内亚比绍", "🇬🇼", "🇬🇼|几内亚比绍|(?:^|[^A-Za-z])GW(?:$|[^A-Za-z])|guinea-bissau|guinea[\\s_-]*bissau"),
    ("肯尼亚", "🇰🇪", "🇰🇪|肯尼亚|(?:^|[^A-Za-z])KE(?:$|[^A-Za-z])|kenya|nairobi|内罗毕"),
    ("莱索托", "🇱🇸", "🇱🇸|莱索托|(?:^|[^A-Za-z])LS(?:$|[^A-Za-z])|lesotho"),
    ("利比里亚", "🇱🇷", "🇱🇷|利比里亚|(?:^|[^A-Za-z])LR(?:$|[^A-Za-z])|liberia"),
    ("利比亚", "🇱🇾", "🇱🇾|利比亚|(?:^|[^A-Za-z])LY(?:$|[^A-Za-z])|\\blibya\\b"),
    ("马达加斯加", "🇲🇬", "🇲🇬|马达加斯加|(?:^|[^A-Za-z])MG(?:$|[^A-Za-z])|madagascar"),
    ("马拉维", "🇲🇼", "🇲🇼|马拉维|(?:^|[^A-Za-z])MW(?:$|[^A-Za-z])|malawi"),
    ("马里", "🇲🇱", "🇲🇱|马里|(?:^|[^A-Za-z])ML(?:$|[^A-Za-z])|\\bmali\\b"),
    ("毛里塔尼亚", "🇲🇷", "🇲🇷|毛里塔尼亚|(?:^|[^A-Za-z])MR(?:$|[^A-Za-z])|mauritania"),
    ("毛里求斯", "🇲🇺", "🇲🇺|毛里求斯|(?:^|[^A-Za-z])MU(?:$|[^A-Za-z])|mauritius"),
    ("摩洛哥", "🇲🇦", "🇲🇦|摩洛哥|(?:^|[^A-Za-z])MA(?:$|[^A-Za-z])|morocco|casablanca|卡萨布兰卡"),
    ("莫桑比克", "🇲🇿", "🇲🇿|莫桑比克|(?:^|[^A-Za-z])MZ(?:$|[^A-Za-z])|mozambique"),
    ("纳米比亚", "🇳🇦", "🇳🇦|纳米比亚|(?:^|[^A-Za-z])NA(?:$|[^A-Za-z])|\\bnamibia\\b"),
    ("尼日尔", "🇳🇪", "🇳🇪|尼日尔|(?:^|[^A-Za-z])NE(?:$|[^A-Za-z])|\\bniger\\b"),
    ("尼日利亚", "🇳🇬", "🇳🇬|尼日利亚|(?:^|[^A-Za-z])NG(?:$|[^A-Za-z])|nigeria|lagos|拉各斯"),
    ("卢旺达", "🇷🇼", "🇷🇼|卢旺达|(?:^|[^A-Za-z])RW(?:$|[^A-Za-z])|rwanda"),
    ("圣多美和普林西比", "🇸🇹", "🇸🇹|圣多美和普林西比|(?:^|[^A-Za-z])ST(?:$|[^A-Za-z])|sao[\\s_-]*tome"),
    ("塞内加尔", "🇸🇳", "🇸🇳|塞内加尔|(?:^|[^A-Za-z])SN(?:$|[^A-Za-z])|senegal"),
    ("塞舌尔", "🇸🇨", "🇸🇨|塞舌尔|(?:^|[^A-Za-z])SC(?:$|[^A-Za-z])|seychelles"),
    ("塞拉利昂", "🇸🇱", "🇸🇱|塞拉利昂|(?:^|[^A-Za-z])SL(?:$|[^A-Za-z])|sierra[\\s_-]*leone"),
    ("索马里", "🇸🇴", "🇸🇴|索马里|(?:^|[^A-Za-z])SO(?:$|[^A-Za-z])|somalia"),
    ("南苏丹", "🇸🇸", "🇸🇸|南苏丹|(?:^|[^A-Za-z])SS(?:$|[^A-Za-z])|south[\\s_-]*sudan"),
    ("苏丹", "🇸🇩", "🇸🇩|苏丹|(?:^|[^A-Za-z])SD(?:$|[^A-Za-z])|\\bsudan\\b"),
    ("坦桑尼亚", "🇹🇿", "🇹🇿|坦桑尼亚|(?:^|[^A-Za-z])TZ(?:$|[^A-Za-z])|tanzania"),
    ("多哥", "🇹🇬", "🇹🇬|多哥|(?:^|[^A-Za-z])TG(?:$|[^A-Za-z])|\\btogo\\b"),
    ("突尼斯", "🇹🇳", "🇹🇳|突尼斯|(?:^|[^A-Za-z])TN(?:$|[^A-Za-z])|tunisia"),
    ("乌干达", "🇺🇬", "🇺🇬|乌干达|(?:^|[^A-Za-z])UG(?:$|[^A-Za-z])|uganda"),
    ("赞比亚", "🇿🇲", "🇿🇲|赞比亚|(?:^|[^A-Za-z])ZM(?:$|[^A-Za-z])|zambia"),
    ("津巴布韦", "🇿🇼", "🇿🇼|津巴布韦|(?:^|[^A-Za-z])ZW(?:$|[^A-Za-z])|zimbabwe"),
    ("阿富汗", "🇦🇫", "🇦🇫|阿富汗|afghanistan"),
    ("亚美尼亚", "🇦🇲", "🇦🇲|亚美尼亚|armenia"),
    ("阿塞拜疆", "🇦🇿", "🇦🇿|阿塞拜疆|azerbaijan"),
    ("巴林", "🇧🇭", "🇧🇭|巴林|bahrain"),
    ("孟加拉国", "🇧🇩", "🇧🇩|孟加拉国|bangladesh"),
    ("不丹", "🇧🇹", "🇧🇹|不丹|bhutan"),
    ("格鲁吉亚", "🇬🇪", "🇬🇪|格鲁吉亚|georgia"),
    ("伊朗", "🇮🇷", "🇮🇷|伊朗|iran"),
    ("伊拉克", "🇮🇶", "🇮🇶|伊拉克|iraq"),
    ("以色列", "🇮🇱", "🇮🇱|以色列|israel"),
    ("约旦", "🇯🇴", "🇯🇴|约旦|jordan"),
    ("哈萨克斯坦", "🇰🇿", "🇰🇿|哈萨克斯坦|kazakhstan"),
    ("科威特", "🇰🇼", "🇰🇼|科威特|kuwait"),
    ("吉尔吉斯斯坦", "🇰🇬", "🇰🇬|吉尔吉斯斯坦|kyrgyzstan"),
    ("黎巴嫩", "🇱🇧", "🇱🇧|黎巴嫩|lebanon"),
    ("马尔代夫", "🇲🇻", "🇲🇻|马尔代夫|maldives"),
    ("蒙古", "🇲🇳", "🇲🇳|蒙古|mongolia"),
    ("尼泊尔", "🇳🇵", "🇳🇵|尼泊尔|nepal"),
    ("朝鲜", "🇰🇵", "🇰🇵|朝鲜|north[\\s_-]*korea|dprk"),
    ("阿曼", "🇴🇲", "🇴🇲|阿曼|oman"),
    ("巴基斯坦", "🇵🇰", "🇵🇰|巴基斯坦|pakistan"),
    ("巴勒斯坦", "🇵🇸", "🇵🇸|巴勒斯坦|palestine|west[\\s_-]*bank|gaza"),
    ("卡塔尔", "🇶🇦", "🇶🇦|卡塔尔|qatar"),
    ("斯里兰卡", "🇱🇰", "🇱🇰|斯里兰卡|sri[\\s_-]*lanka"),
    ("叙利亚", "🇸🇾", "🇸🇾|叙利亚|syria"),
    ("塔吉克斯坦", "🇹🇯", "🇹🇯|塔吉克斯坦|tajikistan"),
    ("东帝汶", "🇹🇱", "🇹🇱|东帝汶|timor[\\s_-]*leste|east[\\s_-]*timor"),
    ("土库曼斯坦", "🇹🇲", "🇹🇲|土库曼斯坦|turkmenistan"),
    ("阿联酋", "🇦🇪", "🇦🇪|阿联酋|迪拜|阿布扎比|dubai|abu[s_-]*dhabi|uae|united[\\s_-]*arab[\\s_-]*emirates"),
    ("乌兹别克斯坦", "🇺🇿", "🇺🇿|乌兹别克斯坦|uzbekistan"),
    ("也门", "🇾🇪", "🇾🇪|也门|yemen"),
    ("澳门", "🇲🇴", "🇲🇴|澳门|macau|macao"),
    ("阿尔巴尼亚", "🇦🇱", "🇦🇱|阿尔巴尼亚|albania"),
    ("安道尔", "🇦🇩", "🇦🇩|安道尔|andorra"),
    ("白俄罗斯", "🇧🇾", "🇧🇾|白俄罗斯|belarus"),
    ("波斯尼亚和黑塞哥维那", "🇧🇦", "🇧🇦|波斯尼亚和黑塞哥维那|bosnia|bosnia[\\s_-]*and[\\s_-]*herzegovina"),
    ("冰岛", "🇮🇸", "🇮🇸|冰岛|iceland"),
    ("列支敦士登", "🇱🇮", "🇱🇮|列支敦士登|liechtenstein"),
    ("摩尔多瓦", "🇲🇩", "🇲🇩|摩尔多瓦|moldova"),
    ("摩纳哥", "🇲🇨", "🇲🇨|摩纳哥|monaco"),
    ("黑山", "🇲🇪", "🇲🇪|黑山|montenegro"),
    ("北马其顿", "🇲🇰", "🇲🇰|北马其顿|north[\\s_-]*macedonia|macedonia"),
    ("挪威", "🇳🇴", "🇳🇴|挪威|norway"),
    ("圣马力诺", "🇸🇲", "🇸🇲|圣马力诺|san[\\s_-]*marino"),
    ("塞尔维亚", "🇷🇸", "🇷🇸|塞尔维亚|serbia"),
    ("瑞士", "🇨🇭", "🇨🇭|瑞士|switzerland"),
    ("乌克兰", "🇺🇦", "🇺🇦|乌克兰|ukraine"),
    ("梵蒂冈", "🇻🇦", "🇻🇦|梵蒂冈|vatican"),
    ("科索沃", "🇽🇰", "🇽🇰|科索沃|kosovo"),
    ("巴哈马", "🇧🇸", "🇧🇸|巴哈马|bahamas"),
    ("巴巴多斯", "🇧🇧", "🇧🇧|巴巴多斯|barbados"),
    ("伯利兹", "🇧🇿", "🇧🇿|伯利兹|belize"),
    ("哥斯达黎加", "🇨🇷", "🇨🇷|哥斯达黎加|costa[\\s_-]*rica"),
    ("古巴", "🇨🇺", "🇨🇺|古巴|cuba"),
    ("多米尼克", "🇩🇲", "🇩🇲|多米尼克|dominica"),
    ("多米尼加", "🇩🇴", "🇩🇴|多米尼加|dominican[\\s_-]*republic|dominican"),
    ("萨尔瓦多", "🇸🇻", "🇸🇻|萨尔瓦多|el[\\s_-]*salvador"),
    ("格林纳达", "🇬🇩", "🇬🇩|格林纳达|grenada"),
    ("危地马拉", "🇬🇹", "🇬🇹|危地马拉|guatemala"),
    ("海地", "🇭🇹", "🇭🇹|海地|haiti"),
    ("洪都拉斯", "🇭🇳", "🇭🇳|洪都拉斯|honduras"),
    ("牙买加", "🇯🇲", "🇯🇲|牙买加|jamaica"),
    ("尼加拉瓜", "🇳🇮", "🇳🇮|尼加拉瓜|nicaragua"),
    ("巴拿马", "🇵🇦", "🇵🇦|巴拿马|panama"),
    ("圣基茨和尼维斯", "🇰🇳", "🇰🇳|圣基茨和尼维斯|saint[\\s_-]*kitts|st[\\s_-]*kitts"),
    ("圣卢西亚", "🇱🇨", "🇱🇨|圣卢西亚|saint[\\s_-]*lucia|st[\\s_-]*lucia"),
    ("圣文森特和格林纳丁斯", "🇻🇨", "🇻🇨|圣文森特和格林纳丁斯|saint[\\s_-]*vincent|st[\\s_-]*vincent"),
    ("特立尼达和多巴哥", "🇹🇹", "🇹🇹|特立尼达和多巴哥|trinidad[\\s_-]*and[\\s_-]*tobago"),
    ("安提瓜和巴布达", "🇦🇬", "🇦🇬|安提瓜和巴布达|antigua[\\s_-]*and[\\s_-]*barbuda"),
    ("哥伦比亚", "🇨🇴", "🇨🇴|哥伦比亚|波哥大|麦德林|(?:^|[^A-Za-z])CO(?:$|[^A-Za-z])|bogot[aá]|medellin|colombia"),
    ("智利", "🇨🇱", "🇨🇱|智利|chile"),
    ("秘鲁", "🇵🇪", "🇵🇪|秘鲁|peru"),
    ("乌拉圭", "🇺🇾", "🇺🇾|乌拉圭|uruguay"),
    ("巴拉圭", "🇵🇾", "🇵🇾|巴拉圭|paraguay"),
    ("玻利维亚", "🇧🇴", "🇧🇴|玻利维亚|bolivia"),
    ("厄瓜多尔", "🇪🇨", "🇪🇨|厄瓜多尔|ecuador"),
    ("委内瑞拉", "🇻🇪", "🇻🇪|委内瑞拉|venezuela"),
    ("圭亚那", "🇬🇾", "🇬🇾|圭亚那|guyana"),
    ("苏里南", "🇸🇷", "🇸🇷|苏里南|suriname"),
    ("新西兰", "🇳🇿", "🇳🇿|新西兰|new[\\s_-]*zealand|auckland|奥克兰|wellington|惠灵顿"),
    ("斐济", "🇫🇯", "🇫🇯|斐济|fiji"),
    ("巴布亚新几内亚", "🇵🇬", "🇵🇬|巴布亚新几内亚|papua[\\s_-]*new[\\s_-]*guinea"),
    ("所罗门群岛", "🇸🇧", "🇸🇧|所罗门群岛|solomon[\\s_-]*islands"),
    ("瓦努阿图", "🇻🇺", "🇻🇺|瓦努阿图|vanuatu"),
    ("萨摩亚", "🇼🇸", "🇼🇸|萨摩亚|samoa"),
    ("汤加", "🇹🇴", "🇹🇴|汤加|tonga"),
    ("基里巴斯", "🇰🇮", "🇰🇮|基里巴斯|kiribati"),
    ("图瓦卢", "🇹🇻", "🇹🇻|图瓦卢|tuvalu"),
    ("瑙鲁", "🇳🇷", "🇳🇷|瑙鲁|nauru"),
    ("帕劳", "🇵🇼", "🇵🇼|帕劳|palau"),
    ("马绍尔群岛", "🇲🇭", "🇲🇭|马绍尔群岛|marshall[\\s_-]*islands"),
    ("密克罗尼西亚", "🇫🇲", "🇫🇲|密克罗尼西亚|micronesia|federated[\\s_-]*states[\\s_-]*of[\\s_-]*micronesia"),
    ("关岛", "🇬🇺", "🇬🇺|关岛|guam"),
    ("波多黎各", "🇵🇷", "🇵🇷|波多黎各|puerto[\\s_-]*rico"),
    ("百慕大", "🇧🇲", "🇧🇲|百慕大|bermuda"),
    ("格陵兰", "🇬🇱", "🇬🇱|格陵兰|greenland"),
    ("库拉索", "🇨🇼", "🇨🇼|库拉索|curacao|curaçao"),
    ("阿鲁巴", "🇦🇼", "🇦🇼|阿鲁巴|aruba"),
    ("开曼群岛", "🇰🇾", "🇰🇾|开曼群岛|cayman[\\s_-]*islands"),
    ("英属维尔京群岛", "🇻🇬", "🇻🇬|英属维尔京群岛|british[\\s_-]*virgin[\\s_-]*islands"),
    ("美属维尔京群岛", "🇻🇮", "🇻🇮|美属维尔京群岛|us[\\s_-]*virgin[\\s_-]*islands|u\\.s\\.[\\s_-]*virgin[\\s_-]*islands"),
    ("新喀里多尼亚", "🇳🇨", "🇳🇨|新喀里多尼亚|new[\\s_-]*caledonia"),
    ("法属波利尼西亚", "🇵🇫", "🇵🇫|法属波利尼西亚|french[\\s_-]*polynesia"),
    ("库克群岛", "🇨🇰", "🇨🇰|库克群岛|cook[\\s_-]*islands"),
    ("纽埃", "🇳🇺", "🇳🇺|纽埃|niue"),
]
REGION_RES = []
for _rn, _flag, _src in REGION_DEFS:
    try:
        REGION_RES.append((_rn, re.compile(_src, re.I)))
    except re.error:
        pass
STRONG_INFO = re.compile(
    r"剩余|已用|距离下次|下次重置|套餐|到期|过期|官网|官址|客服|订阅|工单|邮箱|网址"
    r"|流量\s*[:：]|traffic\s*[:：]|\bexpire\b|\bhttps?://|t\.me/", re.I)
# HiClash excludeFilter, verbatim.
EXCLUDE_FILTER = re.compile("\u7fa4|\u8fd4\u5229|\u5faa\u73af|\u5b98\u7f51|\u5ba2\u670d|\u7f51\u7ad9|\u7f51\u5740|\u83b7\u53d6|\u8ba2\u9605|\u6d41\u91cf|\u5230\u671f|\u673a\u573a|\u4e0b\u6b21|\u7248\u672c|\u5b98\u5740|\u5907\u7528|\u8fc7\u671f|\u5df2\u7528|\u8054\u7cfb|\u90ae\u7bb1|\u5de5\u5355|\u8d29\u5356|\u901a\u77e5|\u5012\u5356|\u9632\u6b62|\u56fd\u5185|\u5730\u5740|\u9891\u9053|\u7535\u62a5|\u65e0\u6cd5|\u8bf4\u660e|\u4f7f\u7528|\u63d0\u793a|\u8bbf\u95ee|\u652f\u6301|\u6559\u7a0b|\u5173\u6ce8|\u66f4\u65b0|\u4f5c\u8005|\u52a0\u5165|\u8d85\u65f6|\u6536\u85cf|\u4f18\u60e0|\u798f\u5229|\u9080\u8bf7|\u597d\u53cb|\u5931\u8054|\u9009\u62e9|\u5269\u4f59|\u516c\u76ca|\u53d1\u5e03|DIZTNA|\u901a\u8def|\u767b\u5f55|\u7981\u6b62|\u5b9a\u65f6|\u6e20\u9053|\u7262\u8bb0|\u6c38\u4e45|\u4f59\u989d|\u9601\u4e0b|\u672c\u7ad9|\u5237\u65b0|\u5bfc\u822a|\u5efa\u8bae|\u91cd\u7f6e|\u4ee5\u4e0b|\u8fc7\u6ee4|\u26a0\ufe0f|@|t\\.me\\/\\+|\\bexpire\\b|\\bhttps?:\\/\\/|\\btraffic\\b", re.I)
# Traditional → Simplified folding for region matching only (names
# themselves are never rewritten) — the script's map.
TRAD2SIMP = {
    "灣": "湾", "國": "国", "臺": "台", "東": "东", "島": "岛",
    "亞": "亚", "倫": "伦", "蘭": "兰", "馬": "马", "賓": "宾",
    "紐": "纽", "約": "约", "達": "达", "磯": "矶", "聖": "圣",
    "門": "门", "韓": "韩", "羅": "罗", "蘇": "苏", "聯": "联",
    "愛": "爱", "爾": "尔", "烏": "乌", "薩": "萨", "華": "华",
    "頓": "顿", "維": "维", "緬": "缅", "廣": "广",
}
_TRAD_RE = re.compile("[" + "".join(TRAD2SIMP) + "]")


def _fold_trad(text):
    return _TRAD_RE.sub(lambda m: TRAD2SIMP[m.group(0)], str(text))


# Rate / residential pseudo-regions (script's rateRegionDefinitions
# + homeRegionDefinitions), matched in addition to the geo region.
_ICON_BASE = ("https://fastly.jsdelivr.net/gh/dukangalex/HiClash"
              "@assets-v1/Icons/svg/")
EXTRA_DEFS = [
    ("低倍率节点", _ICON_BASE + "Available.svg", re.compile("^(?!.*(?:\u5269|\u671f)).*(?:(?<!\\d)0\\.[0-5]|(?<=[ \\[\\(|\uff5c\u4e28\u2223\u2503\\-\u2010\u2013\u2014\u2212\uff0d\ufe63])0[*\u00d7\u2715\u2716\u2a2f\u2a09x\u500d])|(?:(?<=[ \\[\\(|\uff5c\u4e28\u2223\u2503\\-\u2010\u2013\u2014\u2212\uff0d\ufe63])[*\u00d7\u2715\u2716\u2a2f\u2a09x]0(?=[ \\)\\]]|\u500d|$))|^(?!.*(?:\u5ba2\u6237\u7aef|\u8f6f\u4ef6)).*\u4e0b\u8f7d|\u4f4e\u500d|\u514d\u8d39|(?<![A-Za-z])free(?![A-Za-z])", re.I)),
    ("高倍率节点", _ICON_BASE + "Airport.svg", re.compile("(?<=[ \\[\\(|\uff5c\u4e28\u2223\u2503\\-\u2010\u2013\u2014\u2212\uff0d\ufe63])((?:[*\u00d7\u2715\u2716\u2a2f\u2a09x]\\s*(?:[2-9]\\d*|[1-9]\\d+)(?:\\.\\d+)?)|(?:(?<![\\d.])(?:[2-9]\\d*|[1-9]\\d+)(?:\\.\\d+)?\\s*(?:\u500d|[*\u00d7\u2715\u2716\u2a2f\u2a09x])))", re.I)),
    ("家宽节点", _ICON_BASE + "Server.svg", re.compile("\u5bb6\u5bbd|\u4f4f\u5b85|\u539f\u751f\\s*IP|\u5bb6\u5ead\u5bbd\u5e26|\\bISP\\b|\\bRES\\b|residential", re.I)),
]
AUTO_ICON = _ICON_BASE + "Auto.svg"
OTHER_ICON = _ICON_BASE + "WorldMap.svg"


def _matched_regions(name):
    """The script's getMatchedRegions: longest geo match(es) win;
    rate / home matches are independent. Returns (geo_idx, extra_idx)
    into REGION_DEFS / EXTRA_DEFS."""
    text = _fold_trad(name)
    best = -1
    hits = []
    for i, (_rn, cre) in enumerate(REGION_RES):
        m = cre.search(text)
        if m:
            hits.append((i, len(m.group(0))))
            if len(m.group(0)) > best:
                best = len(m.group(0))
    geo = [i for i, ln in hits if ln == best]
    extras = [i for i, (_n, _ic, cre) in enumerate(EXTRA_DEFS)
              if cre.search(text)]
    return geo, extras


def _region_plan(names):
    """Ordered region pairs: geographic pairs in definition order,
    then rate / home pairs, then the catch-all 其他节点 pair."""
    buckets = {}
    matched = set()
    for n in names:
        if STRONG_INFO.search(n):
            continue
        geo, extras = _matched_regions(n)
        for i in geo:
            buckets.setdefault(("g", i), []).append(n)
        for i in extras:
            buckets.setdefault(("x", i), []).append(n)
        if geo:
            matched.add(n)
    pairs = []
    for i, (rname, _f, _s) in enumerate(REGION_DEFS):
        if ("g", i) in buckets:
            pairs.append((rname, "", buckets[("g", i)]))
    for i, (xname, icon, _c) in enumerate(EXTRA_DEFS):
        if ("x", i) in buckets:
            pairs.append((xname, icon, buckets[("x", i)]))
    other = [n for n in names
             if n not in matched and not STRONG_INFO.search(n)]
    if other:
        pairs.append(("其他节点", OTHER_ICON, other))
    select_names = [q[0] for q in pairs]
    pair_names = []
    for q in pairs:
        pair_names += [q[0] + "-自动选择", q[0], q[0] + "-负载均衡"]
    return {"pairs": pairs, "select_names": select_names,
            "pair_names": pair_names}


def _keep_plain_node(name):
    if STRONG_INFO.search(name):
        return False
    if _matched_regions(name)[0]:
        return True
    return not EXCLUDE_FILTER.search(name)


_INVISIBLE_CHARS = re.compile(
    "[\u00AD\u180E\u200B\u200E\u200F\u202A-\u202E\u2060-\u206F"
    "\uFEFF\u115F\u1160\u3164\uFFA0]")
_FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")


def _normalize_plain_name(name):
    clean = _INVISIBLE_CHARS.sub("", str(name))
    m = _FLAG_RE.search(clean)
    flag = m.group(0) if m else None
    rest = clean.replace(flag, "", 1) if flag else clean
    rest = re.sub(r"\s+", " ", rest).strip()
    geo, _x = _matched_regions(clean)
    region_flag = flag or (REGION_DEFS[geo[0]][1] if geo else None)
    return (region_flag + " " + rest) if region_flag else rest


RESERVED_NAMES = {
    "默认代理", "GLOBAL", "手动选择", "自动选择", "负载均衡", "故障转移",
    "直连", "漏网之鱼", "远控工具", "AdBlock", "FCM", "YouTube",
    "Google", "Claude", "ClaudeAI", "GitHub", "AI", "Microsoft",
    "Apple", "Telegram", "Steam", "TikTok", "Twitter", "Meta",
    "Line", "Netflix", "Emby", "PikPak", "Spotify", "Crypto",
    "EHentai", "链式中转", "其他节点", "其他节点-自动选择",
    "REJECT", "REJECT-DROP", "PASS", "DIRECT",
    "🇨🇳 直连 | 双栈", "🇨🇳 直连 | IPv4优先", "🇨🇳 直连 | IPv6优先",
    "🇨🇳 直连 | 仅IPv4", "🇨🇳 直连 | 仅IPv6",
}
RESERVED_NAMES.update(n for n, _f, _s in REGION_DEFS)
RESERVED_NAMES.update(n + "-自动选择" for n, _f, _s in REGION_DEFS)
RESERVED_NAMES.update(n + "-负载均衡" for n, _f, _s in REGION_DEFS)
RESERVED_NAMES.update(n for n, _i, _c in EXTRA_DEFS)
RESERVED_NAMES.update(n + "-自动选择" for n, _i, _c in EXTRA_DEFS)
RESERVED_NAMES.update(n + "-负载均衡" for n, _i, _c in EXTRA_DEFS)
RESERVED_NAMES.add("其他节点-负载均衡")


def _prepare_plain_nodes(nodes):
    """The script's filterAndNormalizeProxies, mirrored: drop
    built-in / info nodes, normalize names, guard reserved names,
    dedupe keeping the first. Returns (kept, rename_map)."""
    kept = []
    rename_map = {}
    used = set()
    for node in nodes:
        raw = str(node.get("name") or "")
        if str(node.get("type") or "").lower() in ("direct", "reject"):
            continue
        if not _keep_plain_node(raw):
            continue
        nn = _normalize_plain_name(raw)
        if nn in RESERVED_NAMES:
            cand = "节点-" + nn
            i = 2
            while cand in used or cand in RESERVED_NAMES:
                cand = "节点-" + nn + "-" + str(i)
                i += 1
            nn = cand
        if raw not in rename_map:
            rename_map[raw] = nn
        if nn in used:
            continue
        used.add(nn)
        kept.append(node if nn == raw else {**node, "name": nn})
    return kept, rename_map


def build_config(target, items, origin=None, sink=None,
                 xhttp_packet=False):
    body, ctype = _build_config_impl(target, items, sink,
                                     xhttp_packet)
    return _materialize(body, origin), ctype


def _build_config_impl(target, items, sink=None,
                       xhttp_packet=False):
    nodes = gather(items, sink)
    if not nodes:
        raise ValueError("没有可用节点")
    plain_nodes, rename_map = _prepare_plain_nodes(nodes)
    _apply_xhttp_policy(plain_nodes, target, xhttp_packet)
    if not plain_nodes:
        raise ValueError("没有可用节点")
    if target == "singbox":
        cfg = _skeleton("skeleton_singbox.json")
        emitted = []
        for n in plain_nodes:
            try:
                o = sb_emit(n)
            except ValueError:
                # Unsupported in sing-box (masque, snell, ...):
                # dropped like the CF edition, never fatal alone.
                continue
            o.pop("detour", None)
            emitted.append(o)
        if not emitted:
            if any(str(n.get("type") or "").lower() == "masque"
                   for n in plain_nodes):
                raise ValueError(
                    "MASQUE 节点 sing-box 正式版不支持，仅 Mihomo 可用")
            raise ValueError("没有可用节点")
        tags = [o["tag"] for o in emitted]
        endpoints = [o for o in emitted if o.get("type") == "wireguard"]
        if endpoints:
            cfg["endpoints"] = endpoints
        out = []
        for o in cfg["outbounds"]:
            if o.get("type") == "@nodes@":
                out.extend(o2 for o2 in emitted
                           if o2.get("type") != "wireguard")
                continue
            if "outbounds" in o:
                o["outbounds"] = _fill_members(o.get("outbounds"),
                                               [], tags)
            out.append(o)
        # Plain mode has no chain tiers (the script design has
        # none): drop both tier outbounds, strip references, and
        # repair selector defaults that pointed at a tier.
        out = [o for o in out
               if o.get("tag") not in CHAIN_GROUPS]
        for g in out:
            if isinstance(g.get("outbounds"), list):
                g["outbounds"] = [
                    m for m in g["outbounds"]
                    if m not in CHAIN_GROUPS]
            if (g.get("default") in CHAIN_GROUPS
                    and g.get("outbounds")):
                g["default"] = g["outbounds"][0]
        plan = _region_plan(tags)
        pairs = []
        for pname, _icon, members in plan["pairs"]:
            auto = pname + "-自动选择"
            pairs.append({"type": "urltest", "tag": auto,
                          "outbounds": list(members),
                          "url": "https://www.gstatic.com/generate_204",
                          "interval": "1m", "tolerance": 100,
                          "interrupt_exist_connections": False})
            pairs.append({"type": "selector", "tag": pname,
                          "outbounds": [auto] + list(members),
                          "interrupt_exist_connections": False})
        if pairs:
            # Region pairs rank last among outbounds
            # (2026-12-14, aligned with the CF edition).
            out.extend(pairs)
            no_append = {"GLOBAL", "默认代理", "自动选择",
                         "AdBlock", "远控工具", "直连"}
            for g in out:
                if not isinstance(g.get("outbounds"), list):
                    continue
                if g.get("tag") == "默认代理":
                    # 默认代理 = [自动选择, ...regions] in a plain
                    # build: regions sit right after 自动选择.
                    _ai = (g["outbounds"].index("自动选择") + 1
                           if "自动选择" in g["outbounds"] else 0)
                    g["outbounds"] = (g["outbounds"][:_ai]
                                      + plan["select_names"]
                                      + g["outbounds"][_ai:])
                elif g.get("tag") == "GLOBAL":
                    g["outbounds"] = g["outbounds"] + [
                        t for t in plan["pair_names"]
                        if t not in g["outbounds"]]
                elif (g.get("tag") not in no_append
                      and g.get("tag") not in plan["pair_names"]
                      and g.get("type") == "selector"):
                    g["outbounds"] = g["outbounds"] + [
                        t for t in plan["select_names"]
                        if t not in g["outbounds"]]
                if (g.get("default")
                        and g["default"] not in g["outbounds"]):
                    g["default"] = g["outbounds"][0]
        for o in out:
            if (o.get("tag") == "默认代理"
                    and isinstance(o.get("outbounds"), list)
                    and "自动选择" in o["outbounds"]):
                # Plain (non-chain) default of 默认代理 is the
                # auto-pick group (2026-12-06 spec supplement);
                # chain builds put the chain landing group first
                # instead (see _mark_chain_groups_singbox).
                o["outbounds"] = ["自动选择"] + [
                    m for m in o["outbounds"] if m != "自动选择"]
                o["default"] = "自动选择"
        cfg["outbounds"] = _default_group_first(out, "tag")
        return (json.dumps(cfg, ensure_ascii=False, indent=2),
                "application/json; charset=utf-8")
    import yaml
    proxies = []
    for n in plain_nodes:
        pr = clash_emit(n)
        dp = pr.get("dialer-proxy")
        if dp and dp in rename_map:
            pr["dialer-proxy"] = rename_map[dp]
        proxies.append(pr)
    names = [str(pr.get("name")) for pr in proxies]
    cfg = _skeleton("skeleton_clash.json")
    specials = [x for x in cfg.get("proxies") or [] if x != "@NODES@"]
    cfg["proxies"] = proxies + specials
    groups = []
    for g in cfg.get("proxy-groups") or []:
        if g.get("name") in CHAIN_GROUPS:
            continue
        g["proxies"] = _fill_members(g.get("proxies"), [], names)
        if isinstance(g.get("proxies"), list):
            g["proxies"] = [
                m for m in g["proxies"]
                if m not in CHAIN_GROUPS]
        groups.append(g)
    plan = _region_plan(names)
    region_groups = []
    for pname, icon, members in plan["pairs"]:
        auto = pname + "-自动选择"
        load = pname + "-负载均衡"
        region_groups.append({
            "name": auto, "type": "url-test", "interval": 600,
            "timeout": 3000,
            "url": "https://www.apple.com/library/test/success.html",
            "lazy": True, "max-failed-times": 3,
            "empty-fallback": "REJECT", "tolerance": 50,
            "exclude-type": "DIRECT", "icon": AUTO_ICON,
            "hidden": True, "proxies": list(members)})
        sel = {
            "name": pname, "type": "select", "interval": 600,
            "timeout": 3000,
            "url": "https://www.apple.com/library/test/success.html",
            "lazy": True, "max-failed-times": 3,
            "empty-fallback": "REJECT",
            "proxies": [auto] + list(members) + [load]}
        if icon:
            sel["icon"] = icon
        region_groups.append(sel)
        region_groups.append({
            "name": load, "type": "load-balance",
            "strategy": "sticky-sessions", "interval": 600,
            "timeout": 3000,
            "url": "https://www.apple.com/library/test/success.html",
            "lazy": True, "max-failed-times": 3,
            "empty-fallback": "REJECT",
            "exclude-type": "DIRECT", "hidden": True,
            "proxies": list(members)})
    if region_groups:
        # Region pairs rank last in the group list
        # (2026-12-14, aligned with the CF edition).
        groups = groups + region_groups
        no_append = {"GLOBAL", "默认代理", "自动选择",
                     "直连", "AdBlock", "远控工具"}
        for g in groups:
            if not isinstance(g.get("proxies"), list):
                continue
            if g.get("name") == "默认代理":
                # 默认代理 = [自动选择, ...regions] in a plain
                # build: regions sit right after 自动选择.
                _ai = (g["proxies"].index("自动选择") + 1
                       if "自动选择" in g["proxies"] else 0)
                g["proxies"] = (g["proxies"][:_ai]
                                + plan["select_names"]
                                + g["proxies"][_ai:])
            elif g.get("name") == "GLOBAL":
                g["proxies"] = g["proxies"] + [
                    t for t in plan["pair_names"]
                    if t not in g["proxies"]]
            elif (g.get("name") not in no_append
                  and g.get("name") not in plan["pair_names"]):
                g["proxies"] = g["proxies"] + [
                    t for t in plan["select_names"]
                    if t not in g["proxies"]]
    for g in groups:
        if (g.get("name") == "默认代理"
                and isinstance(g.get("proxies"), list)
                and "自动选择" in g["proxies"]):
            # Plain (non-chain) default of 默认代理 is the auto-pick
            # group (2026-12-06 spec supplement); chain builds put
            # the chain landing group first instead.
            g["proxies"] = ["自动选择"] + [
                m for m in g["proxies"] if m != "自动选择"]
    for g in groups:
        # A skeleton default-selected naming a region only holds
        # when that region group exists in this build.
        ds = g.get("default-selected")
        if ds is not None and ds not in (g.get("proxies") or []):
            g.pop("default-selected", None)
    cfg["proxy-groups"] = _default_group_first(groups, "name")
    return (yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False),
            "text/yaml; charset=utf-8")


STAGE = {"cur": "-"}


def sub_convert(target, items, sink=None, xhttp_packet=False):
    """Kept name/signature from the subconverter era; conversion is local."""
    return build_config(target, items, sink=sink,
                        xhttp_packet=xhttp_packet)[0]


# ------------------------------------------------------------------- merge
ENTRY_AUTO = "链式入口"
EXIT_AUTO = "链式落地"
ENTRY_AUTO_SUB = "链式入口-自动选择"
EXIT_AUTO_SUB = "链式落地-自动选择"
CHAIN_GROUPS = (ENTRY_AUTO, EXIT_AUTO, ENTRY_AUTO_SUB, EXIT_AUTO_SUB)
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
OLD_AUTO = "♻️ 自动选择"
TEST_URL = "https://www.gstatic.com/generate_204"
# Fallback DNS when clash-base.json is missing: mirrors the
# skeleton's dual-stack DNS (IPv6 on, fake-ip v6 range,
# fake-ip-disable-mapping pinned false) so the backup path
# never ships a weaker posture than the main paths.
CLASH_DNS = {'enable': True,
 'ipv6': True,
 'use-hosts': True,
 'cache-algorithm': 'arc',
 'prefer-h3': False,
 'use-system-hosts': True,
 'enhanced-mode': 'fake-ip',
 'fake-ip-range': '198.18.0.1/15',
 'fake-ip-range6': '2001:2::1/48',
 'fake-ip-disable-mapping': False,
 'fake-ip-filter': ['rule-set:private',
                    'rule-set:fakeip_filter',
                    'rule-set:geolocation-cn',
                    'rule-set:googlefcm'],
 'default-nameserver': ['https://223.5.5.5/dns-query#DIRECT',
                        'https://1.12.12.12/dns-query#DIRECT',
                        'https://[2400:3200::1]/dns-query#DIRECT',
                        'https://[2402:4e00::]/dns-query#DIRECT'],
 'proxy-server-nameserver': ['https://223.5.5.5/dns-query#DIRECT',
                             'https://doh.pub/dns-query#DIRECT',
                             'https://[2400:3200::1]/dns-query#DIRECT',
                             'https://[2402:4e00::]/dns-query#DIRECT'],
 'nameserver': ['https://cloudflare-dns.com/dns-query#默认代理',
                'https://dns.google/dns-query#默认代理',
                'https://[2606:4700:4700::1111]/dns-query#默认代理',
                'https://[2001:4860:4860::8888]/dns-query#默认代理'],
 'nameserver-policy': {'rule-set:cn': ['https://223.5.5.5/dns-query#DIRECT',
                                       'https://1.12.12.12/dns-query#DIRECT',
                                       'https://[2400:3200::1]/dns-query#DIRECT',
                                       'https://[2402:4e00::]/dns-query#DIRECT']},
 'direct-nameserver': ['https://223.5.5.5/dns-query#DIRECT',
                       'https://1.12.12.12/dns-query#DIRECT',
                       'https://[2400:3200::1]/dns-query#DIRECT',
                       'https://[2402:4e00::]/dns-query#DIRECT'],
 'fake-ip-filter-mode': 'blacklist',
 'respect-rules': False}


# --- Bundled base configuration -------------------------------------------
# Values extracted verbatim from the bundled override script
# (mihomoScript.js) into clash-base.json (same directory). The script's
# default-proxy group is substituted with this converter's main selector
# at load time. If the file is missing, the converter falls back to the
# built-in CLASH_DNS and the simple STUN port rules above.
def _clashbase_load():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "clash-base.json")
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return None

    def sub(v):
        if isinstance(v, str):
            # The script-era main selector name (🔰 节点选择) is
            # rewritten to this converter's main selector (默认代理);
            # the direction matters — the reverse substitution used
            # to rewrite the base file's live 默认代理 references
            # (DNS #默认代理, rule-provider proxy) into a group name
            # that exists in no output of this converter (T573 V3).
            return v.replace("🔰 节点选择", "默认代理")
        if isinstance(v, list):
            return [sub(x) for x in v]
        if isinstance(v, dict):
            return {k: sub(x) for k, x in v.items()}
        return v

    return sub(data)


CLASHBASE = _clashbase_load()


def _nodes(cfg):
    return [o for o in cfg["outbounds"]
            if o.get("type") not in GROUP_TYPES | BUILTIN_TYPES] + \
        [o for o in cfg.get("endpoints") or []
         if o.get("type") == "wireguard"]


# Overlay switches for the sing-box overlay script, fixed for this
# backend (in the app these come from the user's settings; the script
# defaults them all to on when no overlay object exists).
SB_OVERLAY = {
    "chinaDirect": True,
    "adsBlock": True,
    "webrtcProtect": True,
    "disableQuic": True,
    "excludeCnQuic": True,
    "disableIpv6": False,
    "dnsProtect": True,
    "strictRoute": True,
}


def _overlay_chain(enodes, xnodes):
    """Build the sing-box chain config with the bundled overlay script.

    The script (singbox-overlay.js, bundled with two marked backend
    adaptations) rebuilds groups, rules,
    rule-sets and DNS from the leaf nodes. It strips detour by design,
    so chaining is re-applied afterwards: exit outbounds (matched by
    server+port) get their detour back and the entry url-test group is
    appended. Any anomaly (script failure, an exit node lost) returns
    None and the caller falls back to the built-in merge.
    """
    import subprocess
    import tempfile
    here = os.path.dirname(os.path.abspath(__file__))
    script = os.path.join(here, "singbox-overlay.js")
    runner = os.path.join(here, "apply_overlay.js")
    if not (os.path.exists(script) and os.path.exists(runner)):
        return None
    node = next((c for c in NODE_CANDIDATES
                 if c == "node" or os.path.exists(c)), None)
    if node is None:
        return None
    base_out, entry_keys, exit_keys = [], set(), set()
    _en, _xn = _dedupe_chain_names([o.get("tag") for o in enodes],
                                   [o.get("tag") for o in xnodes])
    for o, tag in zip(enodes, _en):
        o = dict(o)
        o["tag"] = tag
        entry_keys.add((o.get("server"), o.get("server_port")))
        base_out.append(o)
    for o, tag in zip(xnodes, _xn):
        o = dict(o)
        o["tag"] = tag
        exit_keys.add((o.get("server"), o.get("server_port")))
        base_out.append(o)
    tmp = tempfile.mkdtemp(prefix="sboverlay-")
    try:
        fin = os.path.join(tmp, "base.json")
        fov = os.path.join(tmp, "overlay.json")
        fout = os.path.join(tmp, "out.json")
        with open(fin, "w", encoding="utf-8") as f:
            json.dump({"outbounds": base_out}, f, ensure_ascii=False)
        with open(fov, "w", encoding="utf-8") as f:
            json.dump(SB_OVERLAY, f)
        r = subprocess.run([node, runner, script, fin, fov, fout],
                           capture_output=True, timeout=60)
        if r.returncode != 0:
            print("singbox overlay failed:", r.stderr.decode()[:300],
                  flush=True)
            return None
        with open(fout, encoding="utf-8") as f:
            out = json.load(f)
    except Exception as e:
        print("singbox overlay error:", e, flush=True)
        return None
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    entry_tags, exit_tags, exit_seen = [], [], 0
    for o in out.get("outbounds") or []:
        key = (o.get("server"), o.get("server_port"))
        if key in exit_keys:
            o["detour"] = ENTRY_AUTO
            exit_seen += 1
            exit_tags.append(o["tag"])
        elif key in entry_keys:
            entry_tags.append(o["tag"])
    if exit_seen < len(exit_keys) or not entry_tags:
        print("singbox overlay: chain re-apply incomplete", flush=True)
        return None
    out.setdefault("outbounds", []).extend([
        {"type": "selector", "tag": ENTRY_AUTO,
         "outbounds": [ENTRY_AUTO_SUB] + list(entry_tags),
         "default": ENTRY_AUTO_SUB,
         "interrupt_exist_connections": False},
        {"type": "urltest", "tag": ENTRY_AUTO_SUB,
         "outbounds": entry_tags, "url": TEST_URL,
         "interval": "180s", "tolerance": 200,
         "interrupt_exist_connections": False}])
    for ib in out.get("inbounds") or []:
        for f in ("sniff", "sniff_override_destination", "sniff_timeout",
                  "domain_strategy"):
            ib.pop(f, None)
    route = out.setdefault("route", {})
    rrules = route.setdefault("rules", [])
    if not any(r.get("action") == "sniff" for r in rrules):
        rrules.insert(0, {"action": "sniff"})
    # BACKEND-ADAPTED (2026-10-25): same group restructure as the
    # clash chain path. The overlay script groups nodes by region,
    # mixing entries and exits, and its auto urltest can pick a
    # single-hop entry. Entries end up only in the entry auto group
    # (plus the manual group, untouched), exits get a dedicated
    # select group leading the main selector, and region groups are
    # removed: emptied ones retarget to the main selector, exit-only
    # ones to the exit group. Selector defaults, detours, DNS
    # detours and rule targets are kept pointing at live groups.
    _obs = out.get("outbounds") or []
    _route = out.get("route") or {}
    _main_tag = "默认代理" if any(
        o.get("tag") == "默认代理" for o in _obs) else \
        (_route.get("final") or "默认代理")
    _groups = {o.get("tag"): o for o in _obs
               if o.get("type") in ("selector", "urltest")}
    if _main_tag not in _groups or not exit_tags:
        print("overlay chain: main selector missing", flush=True)
        return None
    _entry_set = set(entry_tags)
    _exit_set = set(exit_tags)
    for _tag, _g in _groups.items():
        if _tag in (ENTRY_AUTO, ENTRY_AUTO_SUB, "手动选择"):
            continue
        _mem = _g.get("outbounds")
        if isinstance(_mem, list):
            _g["outbounds"] = [m for m in _mem if m not in _entry_set]
    _deleted = set()
    while True:
        _empties = [_t for _t, _g in _groups.items()
                    if _t not in (_main_tag, ENTRY_AUTO)
                    and _t not in _deleted
                    and not (_g.get("outbounds") or [])]
        if not _empties:
            break
        _deleted.update(_empties)
        for _g in _groups.values():
            _mem = _g.get("outbounds")
            if isinstance(_mem, list):
                _g["outbounds"] = [m for m in _mem if m not in _deleted]
    _live = {t: g for t, g in _groups.items() if t not in _deleted}
    _leaf_set = {o.get("tag") for o in _obs
                 if o.get("type") not in ("selector", "urltest")}

    def _sb_leaves(_name, _seen=None):
        if _seen is None:
            _seen = set()
        if _name in _seen:
            return set()
        _seen.add(_name)
        _g = _live.get(_name)
        if _g is None:
            return set()
        _found = set()
        for _m in _g.get("outbounds") or []:
            if _m in _leaf_set:
                _found.add(_m)
            elif _m in _live:
                _found |= _sb_leaves(_m, _seen)
        return _found

    _keep = {_main_tag, ENTRY_AUTO, ENTRY_AUTO_SUB, "手动选择",
             "自动选择", EXIT_AUTO, EXIT_AUTO_SUB}
    _region = set()
    for _t in list(_live):
        if _t in _keep:
            continue
        _lv = _sb_leaves(_t)
        if _lv and _lv <= _exit_set:
            _region.add(_t)
    _gone = _deleted | _region

    def _sb_retarget(_name):
        if _name in _region:
            return EXIT_AUTO
        if _name in _deleted:
            return _main_tag
        return _name

    _exit_group = {"type": "selector", "tag": EXIT_AUTO,
                   "outbounds": [EXIT_AUTO_SUB] + list(exit_tags),
                   "default": EXIT_AUTO_SUB,
                   "interrupt_exist_connections": False}
    _exit_sub = {"type": "urltest", "tag": EXIT_AUTO_SUB,
                 "outbounds": list(exit_tags), "url": TEST_URL,
                 "interval": "180s", "tolerance": 200,
                 "interrupt_exist_connections": False}
    for _t, _g in _live.items():
        if _t in _region:
            continue
        _mem = _g.get("outbounds")
        if isinstance(_mem, list):
            _new_mem = []
            for _m in _mem:
                if _m in _region:
                    _tgt = EXIT_AUTO
                elif _m in _deleted or _m == _t:
                    continue
                else:
                    _tgt = _m
                if _tgt not in _new_mem:
                    _new_mem.append(_tgt)
            _g["outbounds"] = _new_mem
    for _t, _g in _live.items():
        if _t in _region:
            continue
        _d = _g.get("default")
        _mem = _g.get("outbounds") or []
        if _d is not None and _d not in _mem:
            if _d in _region and EXIT_AUTO in _mem:
                _g["default"] = EXIT_AUTO
            elif _mem:
                _g["default"] = _mem[0]
            else:
                _g.pop("default", None)
    for _r in _route.get("rules") or []:
        if _r.get("outbound") in _gone:
            _r["outbound"] = _sb_retarget(_r.get("outbound"))
    for _srv in (out.get("dns") or {}).get("servers") or []:
        if _srv.get("detour") in _gone:
            _srv["detour"] = _sb_retarget(_srv.get("detour"))
    _final_obs = [_exit_group, _exit_sub]
    if ENTRY_AUTO in _live:
        _final_obs.append(_live[ENTRY_AUTO])
    if ENTRY_AUTO_SUB in _live:
        _final_obs.append(_live[ENTRY_AUTO_SUB])
    for _o in _obs:
        if _o.get("tag") in _gone or _o.get("tag") in (ENTRY_AUTO, ENTRY_AUTO_SUB):
            continue
        if _o.get("detour") in _gone:
            _o["detour"] = _sb_retarget(_o.get("detour"))
        _final_obs.append(_o)
    _main_g = _live.get(_main_tag) or {}
    _mem = [m for m in (_main_g.get("outbounds") or [])
            if m not in (EXIT_AUTO, ENTRY_AUTO)]
    # The entry group is never a selectable landing choice: picking
    # it alone would bypass the exit hop (AngelaMihomo chain logic).
    _main_g["outbounds"] = [EXIT_AUTO] + _mem
    _main_g["default"] = EXIT_AUTO
    out["outbounds"] = _align_fallback_singbox(_final_obs, entry_tags)
    return json.dumps(out, ensure_ascii=False, indent=2), \
        "application/json; charset=utf-8"


def _ech_query_names(cfg):
    """ECH query names that need a live DNS HTTPS fetch at dial time:
    outbounds/endpoints whose tls.ech has no inline config list. Mirrors
    the ECH query-route scan a client applies to configs it builds."""
    names = []
    for key in ("outbounds", "endpoints"):
        for o in cfg.get(key) or []:
            if not isinstance(o, dict):
                continue
            tls = o.get("tls") or {}
            ech = tls.get("ech") or {}
            if not isinstance(ech, dict) or not ech:
                continue
            if ech.get("enabled") is False:
                continue
            q = str(ech.get("query_server_name") or
                    ech.get("query-server-name") or "").strip()
            if not q and not ech.get("config"):
                q = str(tls.get("server_name") or "").strip()
            if q and q not in names:
                names.append(q)
    return names


_ECH_CFG_CACHE = {}


def _fetch_ech_config(name):
    """Fetch the live ECHConfigList for a query name via AliDNS DoH
    (JSON API), server-side where the network is clean. The HTTPS
    record's TTL is about a minute, so a phone-side fetch lands on
    nearly every fresh chained connection; inlining the config at
    generation time removes that round trip from the dial path.
    Returns the base64 config string, or None on any failure."""
    if name in _ECH_CFG_CACHE:
        return _ECH_CFG_CACHE[name]
    result = None
    try:
        url = ("https://dns.alidns.com/resolve?name=" +
               urllib.parse.quote(name) + "&type=HTTPS")
        req = urllib.request.Request(url, headers={
            "Accept": "application/dns-json", "User-Agent": BROWSER_UA})
        with urllib.request.urlopen(req, timeout=6) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        for ans in data.get("Answer") or []:
            text = str(ans.get("data") or "")
            if 'ech="' in text:
                result = text.split('ech="', 1)[1].split('"', 1)[0]
                if result:
                    break
                result = None
    except Exception:
        result = None
    _ECH_CFG_CACHE[name] = result
    return result


def _ensure_ech_route(cfg):
    """ECH self-sufficiency for generated full configs (2026-10-26).

    Airport entry nodes carry ECH whose config list is fetched with a
    DNS HTTPS query at dial time, but the generated DNS rules reject
    HTTPS/SVCB queries wholesale, so every chained dial died with
    "fetch ECH config list: REFUSED" on the phone. Some clients apply
    this same fix to configs they build themselves (a dedicated AliDNS
    DoH server detoured via a plain direct outbound, plus a prepended
    domain rule for the ECH names) but deliberately leave full sing-box
    files alone, so the generated file must carry the routing itself. On top of the route, the current ECHConfigList
    is inlined into each ECH outbound at generation time (the record
    TTL is ~56s, so runtime fetching repeats constantly and adds a
    DoH round trip to most fresh chained connections); the route
    stays as the fallback if an inlined config ever goes stale."""
    names = _ech_query_names(cfg)
    if not names:
        return cfg
    for key in ("outbounds", "endpoints"):
        for o in cfg.get(key) or []:
            if not isinstance(o, dict):
                continue
            ech = (o.get("tls") or {}).get("ech") or {}
            if not isinstance(ech, dict) or not ech:
                continue
            if ech.get("enabled") is False or ech.get("config"):
                continue
            q = str(ech.get("query_server_name") or
                    ech.get("query-server-name") or "").strip()
            if not q:
                continue
            fetched = _fetch_ech_config(q)
            if fetched:
                # sing-box wants the ECHConfigList PEM-armored
                # ("invalid ECH configs pem" otherwise); the DNS
                # record carries it as bare base64.
                wrapped = "\n".join(
                    fetched[i:i + 64] for i in range(0, len(fetched), 64))
                ech["config"] = ["-----BEGIN ECH CONFIGS-----\n" + wrapped +
                                  "\n-----END ECH CONFIGS-----"]
    outs = cfg.setdefault("outbounds", [])
    bypass = None
    for o in outs:
        if isinstance(o, dict) and o.get("type") == "direct" and o.get("tag"):
            if str(o["tag"]).lower() == "direct":
                bypass = o
                break
            if bypass is None:
                bypass = o
    if bypass is None:
        bypass = {"type": "direct", "tag": "direct", "connect_timeout": "8s"}
        outs.append(bypass)
    elif not any(k in bypass for k in ("connect_timeout", "domain_resolver",
                                      "override_address", "override_port",
                                      "proxy_protocol")):
        # An empty direct outbound is not a valid detour target.
        bypass["connect_timeout"] = "8s"
    dns = cfg.setdefault("dns", {})
    servers = dns.setdefault("servers", [])
    tag = None
    for s in servers:
        if isinstance(s, dict) and str(s.get("tag", "")).startswith("ech-"):
            tag = s["tag"]
            s["detour"] = bypass["tag"]
            break
    if tag is None:
        tag = "ech-dns"
        if not any(isinstance(s, dict) and s.get("tag") == tag
                   for s in servers):
            servers.append({
                "type": "https", "tag": "ech-dns", "server": "223.5.5.5",
                "server_port": 443, "path": "/dns-query",
                "tls": {"enabled": True, "server_name": "dns.alidns.com"},
                "detour": bypass["tag"],
            })
    rules = dns.setdefault("rules", [])
    covered = set()
    for r in rules:
        if isinstance(r, dict) and r.get("server") == tag:
            d = r.get("domain")
            if isinstance(d, str):
                covered.add(d.lower())
            elif isinstance(d, list):
                covered.update(str(x).lower() for x in d)
    missing = [n for n in names if n.lower() not in covered]
    if missing:
        rules.insert(0, {"domain": missing, "action": "route",
                         "server": tag})
    return cfg


def _ech_fix_body(body):
    try:
        cfg = json.loads(body)
    except Exception:
        return body
    if _ech_query_names(cfg):
        _ensure_ech_route(cfg)
        return json.dumps(cfg, ensure_ascii=False, indent=2)
    return body


# ------------------------------------------------------- own rule system
# Since 2026-10-27 the chain configs are assembled from backend-owned
# skeletons (skeleton_clash.json / skeleton_singbox.json in this
# directory, harvested from the last script-built outputs and frozen):
# groups, rules, DNS and sniffer match what the bundled override / overlay
# scripts produced, but every rule file is an official source
# (MetaCubeX meta-rules-dat for mihomo, SagerNet sing-geosite /
# sing-geoip for sing-box) served from our own mirror under /rules/
# and refreshed daily by refresh_rules.py. The scripts stay on disk
# as an automatic fallback if a skeleton is missing or a build
# fails, so rollback needs no action.
_SKELETON_CACHE = {}
_MANIFEST_CACHE = None
_RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "rules_files")
_MEMBER_TOKENS = ("@ENTRIES@", "@EXITS@", "@ALL@", "@POOL@")


def _skeleton(name):
    if name not in _SKELETON_CACHE:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            name)
        with open(path, encoding="utf-8") as f:
            _SKELETON_CACHE[name] = json.load(f)
    return copy.deepcopy(_SKELETON_CACHE[name])


def _materialize(body, origin):
    """Fill the __PUBLIC_ORIGIN__ placeholder carried by the skeletons
    and the clash base with the origin this service is reached under,
    so generated rule-provider URLs point at this service's own
    /rules/ mirror. Without an origin the body passes through."""
    if origin and isinstance(body, str) and "__PUBLIC_ORIGIN__" in body:
        return body.replace("__PUBLIC_ORIGIN__", origin)
    return body


def _manifest_dsts():
    global _MANIFEST_CACHE
    if _MANIFEST_CACHE is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "rules_manifest.json")
        with open(path, encoding="utf-8") as f:
            _MANIFEST_CACHE = {e["dst"] for e in json.load(f)}
    return _MANIFEST_CACHE


def _fill_members(mem, entry_names, exit_names):
    if not isinstance(mem, list):
        return mem
    out = []
    for m in mem:
        if m == "@ENTRIES@":
            out.extend(entry_names)
        elif m == "@EXITS@":
            out.extend(exit_names)
        elif m == "@POOL@":
            # The shared node pool （自动选择）: entry-side in a
            # chain build (picking a
            # pool node never chains), the whole node set in a
            # plain build, where entries are empty and exits carry
            # every node.
            out.extend(entry_names if entry_names else exit_names)
        elif m in _MEMBER_TOKENS:
            out.extend(entry_names)
            out.extend(exit_names)
        else:
            out.append(m)
    return out


def _dedupe_chain_names(entry_names, exit_names):
    """Entry nodes keep their original names; exit nodes carry
    the chain marker "⛓/ " (AngelaMihomo profile_chain_overlay
    provider prefix, user directive 2026-12-14). Cross-pool
    collisions are resolved by suffixing the later name with
    " (2)", " (3)", ... after the marker — entries are taken
    first. Group and reserved names are avoided the same way, so
    no node can shadow a group. Every caller is a chain build;
    plain builds never call this. Returns (entry_names,
    exit_names) aligned with the inputs."""
    used = set(RESERVED_NAMES) | set(CHAIN_GROUPS) | {
        "direct", "Proxy", "自动测速", "⛓ 链式代理"}

    def claim(raw):
        base = str(raw or "").strip() or "节点"
        name = base
        i = 2
        while name in used:
            name = "%s (%d)" % (base, i)
            i += 1
        used.add(name)
        return name

    def mark(raw):
        base = str(raw or "").strip() or "节点"
        return base if base.startswith("⛓/ ") else "⛓/ " + base

    return ([claim(n) for n in entry_names],
            [claim(mark(n)) for n in exit_names])


def _default_group_first(groups, key):
    """Group list order (2026-12-14): 默认代理 first, the other
    functional / policy groups in the middle, region groups last
    (callers append region groups before calling this)."""
    for i, g in enumerate(groups):
        if g.get(key) == "默认代理":
            if i:
                groups.insert(0, groups.pop(i))
            break
    return groups


def _chain_group_order(groups, key):
    """Chain group order, AngelaMihomo style (2026-12-15):
    默认代理 first, then the visible 链式落地 and 链式入口
    select groups (each followed by its hidden auto subgroup),
    then the remaining functional / policy groups in their
    existing order, region groups last (callers append them
    before calling). 链式入口 is a visible group: the entry
    hop can be picked manually or left on its auto subgroup,
    mirroring 链式落地."""
    front = []
    for name in ("默认代理", EXIT_AUTO, EXIT_AUTO_SUB,
                 ENTRY_AUTO, ENTRY_AUTO_SUB):
        for i, g in enumerate(groups):
            if g.get(key) == name:
                front.append(groups.pop(i))
                break
    return front + groups


def _chain_region_groups_clash(entry_names):
    """Entry-side region groups for a chain build, as in the app:
    a hidden url-test auto subgroup (first member = the region's
    default), the entry members, and a hidden load-balance
    subgroup last — [auto, ...members, <region>-负载均衡]. No
    链式落地 inside a region group. Returns (groups, plan)."""
    plan = _region_plan(entry_names)
    groups = []
    for pname, icon, members in plan["pairs"]:
        auto = pname + "-自动选择"
        load = pname + "-负载均衡"
        groups.append({
            "name": auto, "type": "url-test", "url": TEST_URL,
            "interval": 180, "tolerance": 200, "lazy": False,
            "timeout": 5000, "max-failed-times": 3,
            "empty-fallback": "REJECT", "hidden": True,
            "icon": AUTO_ICON, "proxies": list(members)})
        sel = {"name": pname, "type": "select",
               "empty-fallback": "REJECT",
               "proxies": [auto] + list(members) + [load]}
        if icon:
            sel["icon"] = icon
        groups.append(sel)
        groups.append({
            "name": load, "type": "load-balance",
            "strategy": "sticky-sessions", "url": TEST_URL,
            "interval": 180, "lazy": False, "timeout": 5000,
            "max-failed-times": 3, "empty-fallback": "REJECT",
            "hidden": True, "proxies": list(members)})
    return groups, plan


def _inject_chain_regions_clash(groups, plan):
    """Offer the region groups in every selector of a chain build,
    as in the app: 默认代理 is [链式落地, 自动选择, ...regions],
    strategy groups and 漏网之鱼 are [默认代理, 自动选择,
    ...regions, 链式落地] / [默认代理, ...regions, 链式落地]
    (regions before the trailing 链式落地）, GLOBAL gains the
    region groups. 自动选择, 远控工具 / AdBlock / 直连， the four
    chain groups and the region groups themselves are not
    injected. There are no 手动选择 / 故障转移 / 负载均衡
    top-level groups."""
    if not plan["pairs"]:
        return
    skip = {"自动选择", "远控工具", "AdBlock", "直连"} \
        | set(CHAIN_GROUPS) | set(plan["pair_names"])
    for g in groups:
        if not isinstance(g.get("proxies"), list):
            continue
        name = g.get("name")
        if name == "GLOBAL":
            for m in plan["pair_names"]:
                if m not in g["proxies"]:
                    g["proxies"].append(m)
        elif name == "默认代理":
            _ai = (g["proxies"].index("自动选择") + 1
                   if "自动选择" in g["proxies"] else len(g["proxies"]))
            for m in reversed(plan["select_names"]):
                if m not in g["proxies"]:
                    g["proxies"].insert(_ai, m)
        elif name in skip or g.get("type") != "select":
            continue
        else:
            _xi = (g["proxies"].index(EXIT_AUTO)
                   if EXIT_AUTO in g["proxies"] else len(g["proxies"]))
            for m in reversed(plan["select_names"]):
                if m not in g["proxies"]:
                    g["proxies"].insert(_xi, m)


def _chain_region_groups_singbox(entry_names):
    """sing-box twin of _chain_region_groups_clash: urltest auto
    subgroup (180s / 200) plus a selector defaulting to it,
    [auto, ...members]. sing-box has no load-balance type, so no
    load subgroup (format boundary), and no 链式落地 inside."""
    plan = _region_plan(entry_names)
    groups = []
    for pname, _icon, members in plan["pairs"]:
        auto = pname + "-自动选择"
        groups.append({"type": "urltest", "tag": auto,
                       "outbounds": list(members), "url": TEST_URL,
                       "interval": "180s", "tolerance": 200,
                       "interrupt_exist_connections": False})
        groups.append({"type": "selector", "tag": pname,
                       "outbounds": [auto] + list(members),
                       "default": auto,
                       "interrupt_exist_connections": False})
    return groups, plan


def _inject_chain_regions_singbox(outbounds, plan):
    """sing-box twin of _inject_chain_regions_clash （默认代理 is
    [链式落地, 自动选择, ...regions]; strategy groups and
    漏网之鱼 gain the regions before the trailing 链式落地；
    自动选择, AdBlock, 远控工具, 直连， the chain groups and the
    region groups themselves do not)."""
    if not plan["pairs"]:
        return
    skip = {"自动选择", "AdBlock", "远控工具", "直连"} \
        | set(CHAIN_GROUPS) | set(plan["pair_names"])
    for o in outbounds:
        if not isinstance(o.get("outbounds"), list):
            continue
        tag = o.get("tag")
        if tag == "默认代理":
            _ai = (o["outbounds"].index("自动选择") + 1
                   if "自动选择" in o["outbounds"]
                   else len(o["outbounds"]))
            for m in reversed(plan["select_names"]):
                if m not in o["outbounds"]:
                    o["outbounds"].insert(_ai, m)
        elif tag in skip or o.get("type") != "selector":
            continue
        else:
            _xi = (o["outbounds"].index(EXIT_AUTO)
                   if EXIT_AUTO in o["outbounds"]
                   else len(o["outbounds"]))
            for m in reversed(plan["select_names"]):
                if m not in o["outbounds"]:
                    o["outbounds"].insert(_xi, m)


def _region_group_names():
    names = {n for n, _f, _s in REGION_DEFS}
    names |= {n for n, _i, _c in EXTRA_DEFS}
    names.add("其他节点")
    return names | {n + "-自动选择" for n in list(names)} \
        | {n + "-负载均衡" for n in list(names)}


def _align_fallback_clash(groups, entry_names):
    """Bring a fallback chain build (script or built-in merge) to
    the same group shape as the skeleton path, as in the app:
    entry-side region groups rank last ([auto, ...members, load]
    per region, appended after every other group),
    默认代理 is [链式落地, 自动选择, ...regions], strategy
    groups are [默认代理, 自动选择, ...regions, 链式落地],
    漏网之鱼 is [默认代理, ...regions, 链式落地], the 自动选择
    pool is entry-side, and there are no 手动选择 / 故障转移 /
    负载均衡 top-level groups. Existing (exit-side or
    script-mixed) region groups are replaced. Returns the new
    group list."""
    region_groups, plan = _chain_region_groups_clash(entry_names)
    stale = _region_group_names()
    drop = {"手动选择", "故障转移", "负载均衡"}
    groups = [g for g in groups
              if g.get("name") not in drop
              and (g.get("name") not in stale
                   or g.get("name") in CHAIN_GROUPS)]
    names = {g.get("name") for g in groups}
    for g in groups:
        if isinstance(g.get("proxies"), list):
            g["proxies"] = [m for m in g["proxies"]
                            if m not in stale and m not in drop]
    regions = plan["select_names"]
    for g in groups:
        name = g.get("name")
        if not isinstance(g.get("proxies"), list):
            continue
        if name == "默认代理":
            g["proxies"] = [EXIT_AUTO, "自动选择"] + regions
        elif name == "自动选择":
            g["proxies"] = list(entry_names)
        elif name == "GLOBAL":
            g["proxies"] = g["proxies"] + plan["pair_names"]
        elif name in ("远控工具", "AdBlock", "直连") \
                or name in CHAIN_GROUPS or g.get("type") != "select":
            pass
        elif name == "漏网之鱼":
            g["proxies"] = ["默认代理"] + regions + [EXIT_AUTO]
        else:
            head = [m for m in ["默认代理", "自动选择"]
                    if m in names]
            rest = [m for m in g["proxies"]
                    if m not in head and m not in regions
                    and m != EXIT_AUTO]
            g["proxies"] = head + rest + regions + [EXIT_AUTO]
            if g.get("default-selected") == EXIT_AUTO:
                g.pop("default-selected", None)
        ds = g.get("default-selected")
        if ds is not None and ds not in (g.get("proxies") or []):
            g.pop("default-selected", None)
    for g in groups:
        if g.get("name") == ENTRY_AUTO:
            g.pop("hidden", None)
    return _chain_group_order(groups + region_groups, "name")


def _align_fallback_singbox(outbounds, entry_names):
    """sing-box twin of _align_fallback_clash （默认代理 is
    [链式落地, 自动选择, ...regions] defaulting to 链式落地；
    no 手动选择 group, no region load subgroup). Leaf outbounds
    pass through; region groups rank last among outbounds."""
    region_groups, plan = _chain_region_groups_singbox(entry_names)
    stale = _region_group_names()
    outbounds = [o for o in outbounds
                 if o.get("tag") != "手动选择"
                 and (o.get("tag") not in stale
                      or o.get("tag") in CHAIN_GROUPS)]
    names = {o.get("tag") for o in outbounds}
    for o in outbounds:
        if isinstance(o.get("outbounds"), list):
            o["outbounds"] = [m for m in o["outbounds"]
                              if m not in stale and m != "手动选择"]
    regions = plan["select_names"]
    for o in outbounds:
        tag = o.get("tag")
        if not isinstance(o.get("outbounds"), list):
            continue
        if tag == "默认代理":
            o["outbounds"] = [EXIT_AUTO, "自动选择"] + regions
            o["default"] = EXIT_AUTO
        elif tag == "自动选择":
            o["outbounds"] = list(entry_names)
        elif tag in ("远控工具", "AdBlock", "直连") \
                or tag in CHAIN_GROUPS or o.get("type") != "selector":
            pass
        elif tag == "漏网之鱼":
            keep = ["直连"] if "直连" in o["outbounds"] else []
            o["outbounds"] = ["默认代理"] + keep + regions + [EXIT_AUTO]
        else:
            head = [m for m in ["默认代理", "自动选择"]
                    if m in names]
            rest = [m for m in o["outbounds"]
                    if m not in head and m not in regions
                    and m != EXIT_AUTO]
            o["outbounds"] = head + rest + regions + [EXIT_AUTO]
            if o.get("default") == EXIT_AUTO:
                o["default"] = "默认代理"
        d = o.get("default")
        if d is not None and d not in (o.get("outbounds") or []):
            if o.get("outbounds"):
                o["default"] = o["outbounds"][0]
            else:
                o.pop("default", None)
    return _chain_group_order(outbounds + region_groups, "tag")


def _sb_leaf_fix(o):
    """Per-node normalization the sing-box overlay script applies:
    domain_resolver is repointed at the script's CN DNS (any legacy
    domain_strategy is folded into it and dropped), TCP keep-alive
    defaults are set on non-endpoint outbounds, and a stray name
    field differing from the tag is removed. The overlay options
    this backend fixes (SB_OVERLAY) leave the resolver strategy
    empty, matching the script's behavior for those options."""
    if o.get("type") == "wireguard":
        return o
    st = str(o.get("domain_strategy") or "")
    cur = o.get("domain_resolver")
    if isinstance(cur, dict):
        cur["server"] = "dns-cn"
        if st and not cur.get("strategy"):
            cur["strategy"] = st
    elif cur or st:
        o["domain_resolver"] = ({"server": "dns-cn", "strategy": st}
                                if st else "dns-cn")
    o.pop("domain_strategy", None)
    if o.get("type") != "wireguard":
        o["tcp_keep_alive"] = "60s"
        if not o.get("tcp_keep_alive_interval"):
            o["tcp_keep_alive_interval"] = "60s"
    if o.get("name") and o.get("name") != o.get("tag"):
        del o["name"]
    return o


def _masque_chain_exit(p):
    """Chain-exit MASQUE defaults to network: h2.

    QUIC mode needs the entry hop to forward UDP to the WARP
    endpoint; many entries cannot (Vision blocks UDP/443, XUDP
    datagram limits close the QUIC transport) and the tunnel
    dies with "use of closed network connection". CONNECT-IP
    over HTTP/2 rides TCP through the entry instead. An
    explicit network choice is respected; plain conversion
    keeps the QUIC default.
    """
    if str(p.get("type") or "").lower() == "masque" \
            and not p.get("network"):
        p["network"] = "h2"
    return p

def _own_clash_chain(eprox, xprox, origin=None):
    try:
        import yaml
        sk = _skeleton("skeleton_clash.json")
        if origin:
            sk = json.loads(_materialize(
                json.dumps(sk, ensure_ascii=False), origin))
        en, xn = _dedupe_chain_names(
            [p.get("name") for p in eprox],
            [p.get("name") for p in xprox])
        emap = {p.get("name"): n for p, n in zip(eprox, en)}
        entries, exits = [], []
        for p, name in zip(eprox, en):
            p = dict(p)
            p["name"] = name
            if p.get("dialer-proxy") in emap:
                p["dialer-proxy"] = emap[p["dialer-proxy"]]
            entries.append(p)
        for p, name in zip(xprox, xn):
            p = dict(p)
            p["name"] = name
            p["dialer-proxy"] = ENTRY_AUTO
            exits.append(_masque_chain_exit(p))
        specials = [x for x in sk.get("proxies") or []
                    if x != "@NODES@"]
        sk["proxies"] = entries + exits + specials
        groups = sk.get("proxy-groups") or []
        for g in groups:
            g["proxies"] = _fill_members(g.get("proxies"), en, xn)
        region_groups, plan = _chain_region_groups_clash(en)
        _inject_chain_regions_clash(groups, plan)
        for g in groups:
            ds = g.get("default-selected")
            if ds is not None and ds not in (g.get("proxies") or []):
                g.pop("default-selected", None)
        # Chain order: 默认代理, 链式落地, 链式入口, regions
        # last (2026-12-15).
        sk["proxy-groups"] = _chain_group_order(
            groups + region_groups, "name")
        return (yaml.safe_dump(sk, allow_unicode=True, sort_keys=False),
                "text/yaml; charset=utf-8")
    except Exception as e:
        print("own clash chain failed:", e, flush=True)
        return None


def _own_singbox_chain(enodes, xnodes, origin=None):
    try:
        sk = _skeleton("skeleton_singbox.json")
        if origin:
            sk = json.loads(_materialize(
                json.dumps(sk, ensure_ascii=False), origin))
        en, xn = _dedupe_chain_names(
            [o.get("tag") for o in enodes],
            [o.get("tag") for o in xnodes])
        entries, exits = [], []
        for o, tag in zip(enodes, en):
            o = _sb_leaf_fix(dict(o))
            o.pop("detour", None)
            o["tag"] = tag
            entries.append(o)
        for o, tag in zip(xnodes, xn):
            o = _sb_leaf_fix(dict(o))
            o["tag"] = tag
            o["detour"] = ENTRY_AUTO
            exits.append(o)
        endpoints = [o for o in entries + exits
                     if o.get("type") == "wireguard"]
        if endpoints:
            sk["endpoints"] = endpoints
        out = []
        for o in sk.get("outbounds") or []:
            if o.get("type") == "@nodes@":
                out.extend(o2 for o2 in entries
                           if o2.get("type") != "wireguard")
                out.extend(o2 for o2 in exits
                           if o2.get("type") != "wireguard")
                continue
            if "outbounds" in o:
                o["outbounds"] = _fill_members(o.get("outbounds"),
                                               en, xn)
            out.append(o)
        region_groups, plan = _chain_region_groups_singbox(en)
        _inject_chain_regions_singbox(out, plan)
        # Chain order: 默认代理, 链式落地, 链式入口, regions
        # last (2026-12-15).
        out.extend(region_groups)
        sk["outbounds"] = _chain_group_order(out, "tag")
        return (json.dumps(sk, ensure_ascii=False, indent=2),
                "application/json; charset=utf-8")
    except Exception as e:
        print("own singbox chain failed:", e, flush=True)
        return None


# ------------------------------------------------- true-chain alignment
# The chain is entry -> exit for every protocol family: IPv4 never
# bypasses the entry hop. A pure-IPv6 WireGuard exit (allowed-ips
# only IPv6, e.g. only ::/0, or tunnel addresses only IPv6) cannot
# carry IPv4 at all, so chain builds add an exit-side NAT64 segment
# for exactly those exits: DNS64 synthesis (Google + Cloudflare
# public DNS64, bare IPs, raced by the core) maps IPv4 destinations
# into 64:ff9b::/96, which routes through 链式落地 and is translated
# by the third-party NAT64 gateway on the exit side. Dual-stack WG
# exits and non-WG exits get no segment; without a usable NAT64
# gateway the IPv4 side simply does not connect — it never falls
# back to the entry hop or to direct. The segment is explicit in
# the output (node dns / remote-dns-resolve, the 64:ff9b::/96 rule
# and allowed-ips entry) and removable by hand; see README.
NAT64_PREFIX = "64:ff9b::/96"
DNS64_SERVERS = ["2001:4860:4860::6464", "2606:4700:4700::64",
                 "2001:4860:4860::64", "2606:4700:4700::6400"]
# Policy groups whose skeleton default-selected names a region
# (Claude/AI/EHentai -> 美国, TikTok/Crypto -> 日本). In a chain
# build the region groups are entry-side, so preselecting one
# would ride the entry alone and bypass the exit; chain output
# preselects 默认代理 instead. Plain output keeps the region
# preselection (the mark passes below only run on chain builds).
_REGION_PRESELECT_GROUPS = ("Claude", "ClaudeAI", "AI", "TikTok",
                            "Crypto", "EHentai")


def _cidr_is_v6(value):
    return ":" in str(value or "")


def _wg_pure_v6_clash(p):
    """Pure-IPv6 WireGuard proxy (Mihomo shape): allowed-ips only
    IPv6, or tunnel address only IPv6. Dual-stack (an IPv4
    allowed range and an IPv4 address) never triggers."""
    allowed = []
    if isinstance(p.get("allowed-ips"), list):
        allowed += [str(x) for x in p["allowed-ips"]]
    for peer in p.get("peers") or []:
        if isinstance(peer, dict) \
                and isinstance(peer.get("allowed-ips"), list):
            allowed += [str(x) for x in peer["allowed-ips"]]
    if allowed and all(_cidr_is_v6(x) for x in allowed):
        return True
    return bool(p.get("ipv6")) and not p.get("ip")


def _wg_pure_v6_singbox(ep):
    """Pure-IPv6 WireGuard endpoint (sing-box shape), twin of
    _wg_pure_v6_clash."""
    allowed = []
    for peer in ep.get("peers") or []:
        if isinstance(peer, dict) \
                and isinstance(peer.get("allowed_ips"), list):
            allowed += [str(x) for x in peer["allowed_ips"]]
    if allowed and all(_cidr_is_v6(x) for x in allowed):
        return True
    addrs = [str(x) for x in ep.get("address") or []]
    return bool(addrs) and all(_cidr_is_v6(x) for x in addrs)


def _mark_chain_groups_clash(cfg):
    """Final chain pass (aligned with AngelaMihomo), shared by
    every clash chain path (own skeleton, clashbase script,
    fallback merge) so the paths cannot drift apart: no group is
    renamed with a chain glyph any more, 默认代理 keeps 链式落地
    first, the health-check override (gstatic, 180s / 200)
    applies only to the two chain auto subgroups and the region
    auto subgroups — the 自动选择 pool keeps its skeleton
    parameters. True-chain alignment also lands here: the five
    region-preselected policy groups preselect 默认代理, 远控工具
    defaults to DIRECT with no 链式落地 member, entry proxies
    lose any source dialer-proxy, exit proxies lose ip-version,
    and pure-IPv6 WireGuard exits gain the NAT64 segment."""
    groups = cfg.get("proxy-groups") or []
    chain_params = {"url": TEST_URL, "interval": 180, "tolerance": 200,
                    "lazy": False, "timeout": 5000, "max-failed-times": 3}
    for g in groups:
        if not isinstance(g, dict):
            continue
        name = g.get("name") or ""
        if (g.get("type") == "url-test"
                and (name in (ENTRY_AUTO_SUB, EXIT_AUTO_SUB)
                     or name.endswith("-自动选择"))):
            g.update(chain_params)
        if name == "默认代理" and EXIT_AUTO in (g.get("proxies") or []):
            rest = [m for m in g["proxies"] if m != EXIT_AUTO]
            g["proxies"] = [EXIT_AUTO] + rest
            if "default-selected" in g:
                g["default-selected"] = EXIT_AUTO
        if name in _REGION_PRESELECT_GROUPS \
                and "默认代理" in (g.get("proxies") or []):
            g["default-selected"] = "默认代理"
        if name == "远控工具" and isinstance(g.get("proxies"), list):
            # Remote-control tools default to a plain direct
            # connection (the skeleton's own default-selected);
            # the chain landing group is never injected here.
            g["proxies"] = [m for m in g["proxies"]
                            if m != EXIT_AUTO]
            if "DIRECT" in g["proxies"]:
                g["default-selected"] = "DIRECT"
    pure_wg_exits = []
    for p in cfg.get("proxies") or []:
        if not isinstance(p, dict):
            continue
        if p.get("dialer-proxy") == ENTRY_AUTO:
            # Exit proxy: ip-version would let the core pick a
            # family the exit cannot carry; the exit decides.
            p.pop("ip-version", None)
            if str(p.get("type") or "").lower() == "wireguard" \
                    and _wg_pure_v6_clash(p):
                pure_wg_exits.append(p)
        else:
            # Entry (or built-in) proxy: a source dialer-proxy
            # would add an unlisted hop ahead of the entry.
            p.pop("dialer-proxy", None)
    if pure_wg_exits:
        for p in pure_wg_exits:
            p["remote-dns-resolve"] = True
            p["dns"] = list(DNS64_SERVERS)
            peers = [peer for peer in p.get("peers") or []
                     if isinstance(peer, dict)]
            if peers:
                for peer in peers:
                    allowed = peer.get("allowed-ips")
                    if not isinstance(allowed, list):
                        allowed = ["::/0"]
                        peer["allowed-ips"] = allowed
                    if NAT64_PREFIX not in allowed:
                        allowed.append(NAT64_PREFIX)
            allowed = p.get("allowed-ips")
            if isinstance(allowed, list):
                if NAT64_PREFIX not in allowed:
                    allowed.append(NAT64_PREFIX)
            elif not peers:
                p["allowed-ips"] = ["::/0", NAT64_PREFIX]
        rules = cfg.setdefault("rules", [])
        nat64_rule = "IP-CIDR6,%s,%s,no-resolve" % (NAT64_PREFIX,
                                                   EXIT_AUTO)
        if nat64_rule not in rules:
            # Head of the rule list, ahead of the direct-class
            # (private/CN) rules, so synthesized addresses can
            # never be captured by a direct rule.
            rules.insert(0, nat64_rule)
    return cfg


def _finish_chain_clash(body):
    import yaml
    try:
        cfg = yaml.safe_load(body)
        if isinstance(cfg, dict):
            _mark_chain_groups_clash(cfg)
            return yaml.safe_dump(cfg, allow_unicode=True,
                                  sort_keys=False)
    except Exception as e:
        print("chain mark pass (clash) failed:", e, flush=True)
    return body


def _mark_chain_groups_singbox(cfg):
    """sing-box twin of _mark_chain_groups_clash, shared by every
    sing-box chain path (own skeleton, overlay script, fallback
    merge): no chain-glyph renaming, 默认代理 keeps 链式落地
    first and as its default, the health-check override
    (gstatic, 180s / 200) applies only to the two chain auto
    subgroups and the region auto subgroups, the region-
    preselected policy groups default to 默认代理, 远控工具
    defaults to direct with no 链式落地 member, no ip_version:6
    reject rule survives (IPv6 is never blanket-rejected; the
    chain carries it entry -> exit like IPv4), the unreferenced
    dns-remote6 server is dropped, and pure-IPv6 WireGuard exit
    endpoints gain the NAT64 segment. Entry detour stripping
    already happens at assembly on every path and stays."""
    route = cfg.get("route") or {}
    if isinstance(route.get("rules"), list):
        route["rules"] = [
            r for r in route["rules"]
            if not (isinstance(r, dict)
                    and r.get("ip_version") == 6
                    and r.get("action") == "reject")]
    dns = cfg.get("dns") or {}
    if isinstance(dns.get("servers"), list):
        referenced = {r.get("server") for r in dns.get("rules") or []
                      if isinstance(r, dict)}
        referenced.add(dns.get("final"))
        referenced.add(route.get("default_domain_resolver"))
        for o in (cfg.get("outbounds") or []) \
                + (cfg.get("endpoints") or []):
            if isinstance(o, dict):
                dr = o.get("domain_resolver")
                referenced.add(dr.get("server")
                               if isinstance(dr, dict) else dr)
        dns["servers"] = [
            s for s in dns["servers"]
            if not (isinstance(s, dict)
                    and s.get("tag") == "dns-remote6"
                    and "dns-remote6" not in referenced)]
    for o in cfg.get("outbounds") or []:
        if not isinstance(o, dict):
            continue
        tag = o.get("tag") or ""
        if (o.get("type") == "urltest"
                and (tag in (ENTRY_AUTO_SUB, EXIT_AUTO_SUB)
                     or tag.endswith("-自动选择"))):
            o["url"] = TEST_URL
            o["interval"] = "180s"
            o["tolerance"] = 200
        if tag == "默认代理" and EXIT_AUTO in (o.get("outbounds") or []):
            rest = [m for m in o["outbounds"] if m != EXIT_AUTO]
            o["outbounds"] = [EXIT_AUTO] + rest
            o["default"] = EXIT_AUTO
        if tag in _REGION_PRESELECT_GROUPS \
                and "默认代理" in (o.get("outbounds") or []):
            o["default"] = "默认代理"
        if tag == "远控工具" and isinstance(o.get("outbounds"), list):
            o["outbounds"] = [m for m in o["outbounds"]
                              if m != EXIT_AUTO]
            if "direct" in o["outbounds"]:
                o["default"] = "direct"
    pure_wg_exits = [
        ep for ep in cfg.get("endpoints") or []
        if isinstance(ep, dict)
        and str(ep.get("type") or "").lower() == "wireguard"
        and ep.get("detour") == ENTRY_AUTO
        and _wg_pure_v6_singbox(ep)]
    if pure_wg_exits:
        for ep in pure_wg_exits:
            for peer in ep.get("peers") or []:
                if not isinstance(peer, dict):
                    continue
                allowed = peer.get("allowed_ips")
                if not isinstance(allowed, list):
                    allowed = ["::/0"]
                    peer["allowed_ips"] = allowed
                if NAT64_PREFIX not in allowed:
                    allowed.append(NAT64_PREFIX)
        # DNS64 segment, closest sing-box-stable shape: one UDP
        # DNS64 server per pure-IPv6 exit, detoured through that
        # WG endpoint tag (so the query itself rides entry ->
        # exit; sing-box has no multi-server racing equivalent
        # of the Mihomo dns list, so the first Google DNS64
        # address is the upstream), plus a DNS rule sending
        # non-CN AAAA queries to it ahead of the fakeip rule —
        # synthesized 64:ff9b::/96 answers then route through
        # 链式落地 below. CN AAAA keeps its dns-cn6 rule ahead
        # of this one; A queries keep fakeip.
        dns = cfg.setdefault("dns", {})
        servers = dns.setdefault("servers", [])
        existing = {s.get("tag") for s in servers
                    if isinstance(s, dict)}
        for i, ep in enumerate(pure_wg_exits):
            tag = "dns-nat64" if i == 0 else "dns-nat64-%d" % (i + 1)
            if tag not in existing:
                servers.append({
                    "type": "udp", "tag": tag,
                    "server": DNS64_SERVERS[0], "server_port": 53,
                    "detour": ep.get("tag")})
        drules = dns.setdefault("rules", [])
        if not any(isinstance(r, dict)
                   and r.get("server") == "dns-nat64"
                   for r in drules):
            nat64_drule = {"query_type": ["AAAA"],
                           "server": "dns-nat64"}
            fake_idx = next(
                (i for i, r in enumerate(drules)
                 if isinstance(r, dict)
                 and r.get("server") == "dns-fakeip"),
                len(drules))
            drules.insert(fake_idx, nat64_drule)
        route = cfg.setdefault("route", {})
        rrules = route.setdefault("rules", [])
        if not any(isinstance(r, dict)
                   and NAT64_PREFIX in (r.get("ip_cidr") or [])
                   for r in rrules):
            nat64_rrule = {"ip_cidr": [NAT64_PREFIX],
                           "outbound": EXIT_AUTO}
            # Head of the route rules, ahead of the direct-class
            # (private/CN) rules; the leading sniff/hijack and
            # clash-mode action rules keep their place.
            direct_idx = next(
                (i for i, r in enumerate(rrules)
                 if isinstance(r, dict)
                 and (r.get("outbound") == "直连"
                      or (r.get("outbound") == "direct"
                          and "clash_mode" not in r))),
                len(rrules))
            rrules.insert(direct_idx, nat64_rrule)
    return cfg


def _finish_chain_singbox(body):
    try:
        cfg = json.loads(body)
        if isinstance(cfg, dict):
            _mark_chain_groups_singbox(cfg)
            return json.dumps(cfg, ensure_ascii=False, indent=2)
    except Exception as e:
        print("chain mark pass (singbox) failed:", e, flush=True)
    return body

def merge_singbox(entry_items, exit_items, origin=None, sink=None,
                  xhttp_packet=False):
    body, ctype = _merge_singbox_impl(entry_items, exit_items, origin,
                                      sink, xhttp_packet)
    return _materialize(body, origin), ctype


def _merge_singbox_impl(entry_items, exit_items, origin=None,
                        sink=None, xhttp_packet=False):
    STAGE["cur"] = "entry-convert"
    ecfg = json.loads(sub_convert("singbox", entry_items, sink,
                                  xhttp_packet))
    STAGE["cur"] = "exit-convert"
    xcfg = json.loads(sub_convert("singbox", exit_items, sink,
                                  xhttp_packet))
    STAGE["cur"] = "merge"
    # Chain pools never contain the skeleton's built-in specials
    # (direct / REJECT / the 🇨🇳 直连 endpoints): as exits they
    # would break the two-hop lock, as entries they would degrade
    # the chain to one hop.
    def _pool(nodes):
        return [o for o in nodes
                if o.get("tag") not in ("direct", "REJECT")
                and not str(o.get("tag") or "").startswith("🇨🇳 直连")]
    enodes, xnodes = _pool(_nodes(ecfg)), _pool(_nodes(xcfg))
    if not enodes or not xnodes:
        raise ValueError("入口或出口没有可用节点")
    built = _own_singbox_chain(enodes, xnodes, origin)
    if built is not None:
        print("chain target=singbox path=own", flush=True)
        return _ech_fix_body(_finish_chain_singbox(built[0])), built[1]
    scripted = None if any(o.get("type") == "wireguard"
                           for o in enodes + xnodes) \
        else _overlay_chain(enodes, xnodes)
    if scripted is not None:
        print("chain target=singbox path=scripted", flush=True)
        return _ech_fix_body(_finish_chain_singbox(scripted[0])), scripted[1]
    _en0, _xn0 = _dedupe_chain_names([o["tag"] for o in enodes],
                                     [o["tag"] for o in xnodes])
    emap = {o["tag"]: n for o, n in zip(enodes, _en0)}
    xmap = {o["tag"]: n for o, n in zip(xnodes, _xn0)}
    out = [o for o in xcfg["outbounds"]
           if o.get("type") in BUILTIN_TYPES
           or o.get("tag") == "REJECT"
           or str(o.get("tag") or "").startswith("🇨🇳 直连")]
    fallback_endpoints = []
    for o in xnodes:
        o = dict(o)
        o["tag"] = xmap[o["tag"]]
        o["detour"] = ENTRY_AUTO
        if o.get("type") == "wireguard":
            fallback_endpoints.append(o)
        else:
            out.append(o)
    for o in enodes:
        o = dict(o)
        o["tag"] = emap[o["tag"]]
        o.pop("detour", None)
        if o.get("type") == "wireguard":
            fallback_endpoints.append(o)
        else:
            out.append(o)
    if fallback_endpoints:
        xcfg["endpoints"] = fallback_endpoints
    for o in xcfg["outbounds"]:
        if o.get("type") in GROUP_TYPES and o.get("tag") != OLD_AUTO:
            g = dict(o)
            members = [xmap.get(m, m) for m in g.get("outbounds", [])]
            g["outbounds"] = [m for m in members if m != OLD_AUTO]
            if g.get("default") in xmap:
                g["default"] = xmap[g["default"]]
            out.append(g)
    # Every selector offers the chain landing group as a choice
    # (默认代理 is then moved to it first by the mark pass);
    # AdBlock / 远控工具 / 直连 keep their special-purpose shape.
    for g in out:
        if (g.get("type") == "selector"
                and g.get("tag") not in ("AdBlock", "远控工具", "直连")
                and EXIT_AUTO not in g["outbounds"]):
            g["outbounds"].append(EXIT_AUTO)
    # Chain failover tuning (2026-10-29): detection interval
    # tightened 3m -> 1m (a dead node used to stay selected for
    # minutes — field report: selected exit showed Timeout while
    # healthy exits sat unused). Tolerance stays 100: two-hop
    # latency jitter is large, and a tight tolerance makes
    # url-test flap between near-equal exits (client-side logs,
    # AngelaMihomo chain fix, same day).
    # 2026-11-19: interval 1m -> 20s on both tiers (dead-node
    # detection was still gated by the probe round), and the
    # ENTRY tier's tolerance tightened to 50 — entry checks are
    # one-hop with small jitter, so the anti-flap argument for
    # 100 does not apply there; the exit tier keeps 100.
    urltest = {"url": TEST_URL, "interval": "180s", "tolerance": 200}
    _en = [emap[o["tag"]] for o in enodes]
    _xn = [xmap[o["tag"]] for o in xnodes]
    out.append({"type": "selector", "tag": ENTRY_AUTO,
                "outbounds": [ENTRY_AUTO_SUB] + _en,
                "default": ENTRY_AUTO_SUB,
                "interrupt_exist_connections": False})
    out.append({"type": "urltest", "tag": ENTRY_AUTO_SUB,
                "outbounds": _en, **urltest})
    out.append({"type": "selector", "tag": EXIT_AUTO,
                "outbounds": [EXIT_AUTO_SUB] + _xn,
                "default": EXIT_AUTO_SUB,
                "interrupt_exist_connections": False})
    out.append({"type": "urltest", "tag": EXIT_AUTO_SUB,
                "outbounds": _xn, **urltest})
    xcfg["outbounds"] = _align_fallback_singbox(out, _en)
    # Leak prevention: overseas DNS is dialed through the main
    # selector, never straight out; CN DNS keeps its DIRECT detour
    # from the skeleton. (The detour target is the selector that
    # actually exists in this output — an earlier revision named a
    # group this path never emits, T573 V4.)
    for srv in (xcfg.get("dns") or {}).get("servers") or []:
        if srv.get("tag") == "dns_proxy":
            srv["detour"] = "默认代理"
    # Leak prevention + direct-routing pack (inserted right after the
    # leading sniff/hijack action rules):
    #  - WebRTC: STUN/TURN ports and stun domains are rejected outright.
    #  - LAN IPs/domains and CN domains go to the direct group, like
    #    on the main paths. Public-DNS endpoints are NOT direct-routed
    #    (T573 V3/V4): foreign resolvers ride the proxy.
    #  - Ad/tracker rule-set is rejected at the route level too (DNS
    #    already answers those domains with NOERROR).
    route = xcfg.get("route") or {}
    rsets = route.setdefault("rule_set", [])
    if not any(rs.get("tag") == "geosite-cn" for rs in rsets):
        rsets.append({"type": "remote", "tag": "geosite-cn",
                      "format": "binary",
                      "url": "__PUBLIC_ORIGIN__/rules/singbox/geosite-cn.srs",
                      "http_client": "http-direct"})
    # The direct selector this output actually carries (the overlay
    # vocabulary's 🎯 全球直连 tag is never emitted on this path —
    # rules pointing at it dangled, T573 V4).
    direct = "直连"
    extra = [
        {"domain_keyword": ["stun"], "outbound": "REJECT"},
        {"network": ["udp"], "port": [3478, 19302, 5349],
         "outbound": "REJECT"},
        {"ip_is_private": True, "outbound": direct},
        {"domain_suffix": ["lan", "local", "internal", "home.arpa"],
         "outbound": direct},
        {"port": [53], "outbound": "REJECT"},
        {"rule_set": ["geosite-cn"], "outbound": direct},
    ]
    tags = {rs.get("tag") for rs in rsets}
    if "geosite-category-ads-all" in tags:
        extra.append({"rule_set": ["geosite-category-ads-all"],
                      "outbound": "REJECT"})
    rules = route.get("rules") or []
    idx = 0
    while idx < len(rules) and "action" in rules[idx]:
        idx += 1
    route["rules"] = rules[:idx] + extra + rules[idx:]
    # CN domains resolve through the CN resolver explicitly.
    drules = (xcfg.get("dns") or {}).get("rules")
    if drules is not None and not any(
            r.get("rule_set") == ["geosite-cn"] for r in drules):
        drules.insert(0, {"rule_set": ["geosite-cn"], "server": "dns-cn"})
    print("chain target=singbox path=fallback", flush=True)
    _mark_chain_groups_singbox(xcfg)
    return json.dumps(_ensure_ech_route(xcfg), ensure_ascii=False,
                      indent=2), "application/json; charset=utf-8"


_HERE = os.path.dirname(os.path.abspath(__file__))
NODE_CANDIDATES = [
    os.path.join(_HERE, "tools", "node", "bin", "node"),
    "node",
]
if os.environ.get("NODE_BIN"):
    NODE_CANDIDATES.insert(0, os.environ["NODE_BIN"])


def _clashbase_chain(eprox, xprox):
    """Build the clash chain config with the bundled override rule system.

    The merged proxies (entry-prefixed / exit-prefixed) are fed to the
    script's main(); the script rebuilds groups, rules, providers, DNS,
    hosts and sniffer. It strips dialer-proxy while normalizing proxies,
    so chaining is re-applied afterwards: exit proxies (identified by
    server+port) get dialer-proxy back, and the entry url-test group is
    appended. Any failure returns None and the caller falls back to the
    built-in merge.
    """
    import subprocess
    import tempfile
    here = os.path.dirname(os.path.abspath(__file__))
    script = os.path.join(here, "mihomoScript.js")
    runner = os.path.join(here, "apply_clashbase.js")
    if not (os.path.exists(script) and os.path.exists(runner)):
        return None
    base_proxies = []
    entry_keys, exit_keys = set(), set()
    _en, _xn = _dedupe_chain_names([p.get("name") for p in eprox],
                                   [p.get("name") for p in xprox])
    for p, name in zip(eprox, _en):
        p = dict(p)
        p["name"] = name
        entry_keys.add((p.get("server"), p.get("port")))
        base_proxies.append(p)
    for p, name in zip(xprox, _xn):
        p = dict(p)
        p["name"] = name
        exit_keys.add((p.get("server"), p.get("port")))
        base_proxies.append(p)
    node = next((c for c in NODE_CANDIDATES
                 if c == "node" or os.path.exists(c)), None)
    if node is None:
        return None
    tmp = tempfile.mkdtemp(prefix="clashbase-")
    try:
        fin = os.path.join(tmp, "base.json")
        fout = os.path.join(tmp, "out.json")
        with open(fin, "w", encoding="utf-8") as f:
            json.dump({"proxies": base_proxies}, f, ensure_ascii=False)
        r = subprocess.run([node, runner, script, fin, fout],
                           capture_output=True, timeout=60)
        if r.returncode != 0:
            print("clash base run failed:", r.stderr.decode()[:300],
                  flush=True)
            return None
        with open(fout, encoding="utf-8") as f:
            out = json.load(f)
    except Exception as e:
        print("clash base chain error:", e, flush=True)
        return None
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    entry_names, exit_names, exit_seen = [], [], 0
    for p in out.get("proxies") or []:
        key = (p.get("server"), p.get("port"))
        if key in exit_keys:
            p["dialer-proxy"] = ENTRY_AUTO
            _masque_chain_exit(p)
            exit_seen += 1
            exit_names.append(p["name"])
        elif key in entry_keys:
            entry_names.append(p["name"])
        elif p.get("server"):
            # Fail closed, mirroring the sing-box overlay path: a
            # proxy the re-apply cannot classify must never ship
            # without its chain stamp — an exit whose server/port
            # the script rewrote would otherwise sit in the
            # script's groups unchained. Returning None drops to
            # the built-in merge, which stamps by construction.
            print("clash base chain: unclassified proxy",
                  p.get("name"), flush=True)
            return None
    if not entry_names or exit_seen == 0:
        print("clash base chain: entry/exit re-apply failed", flush=True)
        return None
    groups = out.setdefault("proxy-groups", [])
    groups.append({"name": ENTRY_AUTO, "type": "select",
                    "empty-fallback": "REJECT",
                    "proxies": [ENTRY_AUTO_SUB] + list(entry_names)})
    groups.append({"name": ENTRY_AUTO_SUB, "type": "url-test",
                    "url": TEST_URL, "interval": 180, "tolerance": 200, "lazy": False, "timeout": 5000, "max-failed-times": 3,
                    "empty-fallback": "REJECT", "hidden": True,
                    "proxies": entry_names})
    # BACKEND-ADAPTED (2026-10-25): the base DNS baseline bootstraps
    # node-hostname resolution over DoT (tls://223.5.5.5, TCP 853).
    # Bettbox core logs from 2026-10-25 showed 275 cancelled 853 dials
    # in a single night (carrier interference with TCP 853), stalling
    # chain connection setup. Use the same AliDNS over DoH/443 instead.
    _dns = out.get("dns") or {}
    for _key in ("default-nameserver", "proxy-server-nameserver"):
        _lst = _dns.get(_key) or []
        _dns[_key] = [
            "https://223.5.5.5/dns-query#DIRECT"
            if isinstance(_x, str) and _x.startswith("tls://223.5.5.5")
            else _x
            for _x in _lst
        ]
    # BACKEND-ADAPTED (2026-10-25): the override script groups proxies by region,
    # so entry and exit nodes land in the same region group, and its
    # url-test / load-balance groups can silently pick a single-hop
    # entry. Restructure for the chain: entries live only in the
    # entry auto group (plus the manual group, left untouched), exits
    # get a dedicated select group, and both dedicated groups lead
    # the main selector. Region groups keep exits only; groups left
    # empty are removed and rule targets pointing at them are
    # retargeted to the main selector.
    _main_name = "默认代理"
    _groups = out.get("proxy-groups") or []
    _by_name = {g.get("name"): g for g in _groups}
    if _main_name not in _by_name or not exit_names:
        print("clash base chain: main selector missing", flush=True)
        return None
    _entry_set = set(entry_names)
    for _g in _groups:
        if _g.get("name") in (ENTRY_AUTO, ENTRY_AUTO_SUB, "手动选择"):
            continue
        _mem = _g.get("proxies")
        if isinstance(_mem, list):
            _g["proxies"] = [m for m in _mem if m not in _entry_set]
    _deleted = set()
    while True:
        _empties = [g for g in _groups
                    if g.get("name") not in (_main_name, ENTRY_AUTO)
                    and not (g.get("proxies") or [])
                    and not g.get("use")]
        if not _empties:
            break
        for _g in _empties:
            _deleted.add(_g.get("name"))
            _groups.remove(_g)
        for _g in _groups:
            _mem = _g.get("proxies")
            if isinstance(_mem, list):
                _g["proxies"] = [m for m in _mem if m not in _deleted]
    if _deleted:
        def _retarget(_rule):
            if not isinstance(_rule, str):
                return _rule
            _p = _rule.split(",")
            if _p[0] == "MATCH":
                _i = 1
            elif _p[0] in ("AND", "OR", "NOT"):
                _i = len(_p) - 1
            elif len(_p) > 2:
                _i = 2
            else:
                return _rule
            if 0 <= _i < len(_p) and _p[_i].strip() in _deleted:
                _p[_i] = _main_name
                return ",".join(_p)
            return _rule
        out["rules"] = [_retarget(r) for r in out.get("rules") or []]
    _groups.insert(0, {"name": EXIT_AUTO_SUB, "type": "url-test",
                       "url": TEST_URL, "interval": 180,
                       "tolerance": 200,
                       "lazy": False,
                       "timeout": 5000,
                       "max-failed-times": 3,
                       "empty-fallback": "REJECT",
                       "hidden": True,
                       "proxies": list(exit_names)})
    _groups.insert(0, {"name": EXIT_AUTO, "type": "select",
                       "empty-fallback": "REJECT",
                       "proxies": [EXIT_AUTO_SUB] + list(exit_names)})
    _entry_group = _by_name.get(ENTRY_AUTO)
    if _entry_group is not None and _entry_group in _groups:
        _groups.remove(_entry_group)
        _groups.insert(1, _entry_group)
    _main = _by_name[_main_name]
    _mem = [m for m in (_main.get("proxies") or [])
            if m not in (EXIT_AUTO, ENTRY_AUTO)]
    _main["proxies"] = [EXIT_AUTO] + _mem
    out["proxy-groups"] = _groups
    # BACKEND-ADAPTED (2026-10-25): region groups whose reachable leaf
    # nodes are all exits duplicate the exit select group (the user
    # flagged the standalone US group as redundant). Delete them;
    # references from other groups and rule targets are rewritten to
    # the exit select group, which is what a region means for a chain
    # (the exit decides the apparent region).
    _proxy_set = {p.get("name") for p in out.get("proxies") or []}
    _gmap = {g.get("name"): g for g in _groups}

    def _leaves(_name, _seen=None):
        if _seen is None:
            _seen = set()
        if _name in _seen:
            return set()
        _seen.add(_name)
        _g = _gmap.get(_name)
        if _g is None:
            return set()
        _found = set()
        for _m in _g.get("proxies") or []:
            if _m in _proxy_set:
                _found.add(_m)
            elif _m in _gmap:
                _found |= _leaves(_m, _seen)
        return _found

    _keep = {_main_name, ENTRY_AUTO, ENTRY_AUTO_SUB, "手动选择",
             "自动选择", "负载均衡", "故障转移", EXIT_AUTO,
             EXIT_AUTO_SUB}
    _region = set()
    for _g in list(_groups):
        _nm = _g.get("name")
        if _nm in _keep:
            continue
        _lv = _leaves(_nm)
        if _lv and _lv <= set(exit_names):
            _region.add(_nm)
    if _region:
        _groups = [g for g in _groups if g.get("name") not in _region]
        for _g in _groups:
            _mem = _g.get("proxies")
            if isinstance(_mem, list):
                _new_mem = []
                for _m in _mem:
                    _t = EXIT_AUTO if _m in _region else _m
                    if _t not in _new_mem:
                        _new_mem.append(_t)
                _g["proxies"] = _new_mem

        def _retarget_exit(_rule):
            if not isinstance(_rule, str):
                return _rule
            _p = _rule.split(",")
            if _p[0] == "MATCH":
                _i = 1
            elif _p[0] in ("AND", "OR", "NOT"):
                _i = len(_p) - 1
            elif len(_p) > 2:
                _i = 2
            else:
                return _rule
            if 0 <= _i < len(_p) and _p[_i].strip() in _region:
                _p[_i] = EXIT_AUTO
                return ",".join(_p)
            return _rule
        out["rules"] = [_retarget_exit(r) for r in out.get("rules") or []]
        out["proxy-groups"] = _groups
    out["proxy-groups"] = _align_fallback_clash(
        out.get("proxy-groups") or [], entry_names)
    import yaml
    return (yaml.safe_dump(out, allow_unicode=True, sort_keys=False),
            "text/yaml; charset=utf-8")


_CHAIN_TARGETS = ("clash", "singbox", "surge", "loon", "quanx", "v2ray")


def _run_textchain(target, entry_pool, exit_pool):
    """Render a text-format chain config with the bundled
    textchain.js — the CF edition's native text chain renderer,
    extracted verbatim so both editions emit identical Surge /
    Loon / Quantumult X / V2Ray chain output."""
    import subprocess
    here = os.path.dirname(os.path.abspath(__file__))
    script = os.path.join(here, "textchain.js")
    # The candidate list is spelled out here rather than read from
    # the module-level constant: the deployed copy of this file is
    # spliced from a sanitized variant whose constant carries a
    # different name, and this function must run identically in
    # both copies.
    candidates = [os.path.join(here, "tools", "node", "bin", "node"),
                  os.path.join(here, "..", "tools", "node", "bin",
                               "node"),
                  "node"]
    if os.environ.get("NODE_BIN"):
        candidates.insert(0, os.environ["NODE_BIN"])
    node = next((c for c in candidates
                 if c == "node" or os.path.exists(c)), None)
    if node is None or not os.path.exists(script):
        raise ValueError("text chain renderer unavailable")
    r = subprocess.run(
        [node, script],
        input=json.dumps({"target": target, "entries": entry_pool,
                          "exits": exit_pool}),
        capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise ValueError(r.stderr.strip() or "text chain render failed")
    return r.stdout


def merge_text_chain(target, entry_items, exit_items, sink=None,
                     xhttp_packet=False):
    """Chain build for the text formats, mirroring the CF edition's
    mergeTextChain: pools come from this edition's own gather; the
    rendering itself is the shared textchain.js. V2Ray share links
    cannot express a chain, so that target degrades to the exit
    tier's plain link set and the entries are not even fetched."""
    if target == "v2ray":
        STAGE["cur"] = "exit-convert"
        xnodes = _apply_xhttp_policy(gather(exit_items, sink),
                                     target, xhttp_packet)
        STAGE["cur"] = "merge"
        return (_run_textchain(target, [], xnodes),
                "text/plain; charset=utf-8")
    STAGE["cur"] = "entry-convert"
    enodes = _apply_xhttp_policy(gather(entry_items, sink), target,
                                 xhttp_packet)
    STAGE["cur"] = "exit-convert"
    xnodes = _apply_xhttp_policy(gather(exit_items, sink), target,
                                 xhttp_packet)
    STAGE["cur"] = "merge"
    return (_run_textchain(target, enodes, xnodes),
            "text/plain; charset=utf-8")


def _plain_text_local(target, items, sink=None,
                      xhttp_packet=False):
    """Local plain-text rendering for link-only inputs that carry
    HTTP(S) proxy endpoints. The delegated backend reads a bare
    https://host:port item as a subscription URL and fails on it,
    while the native renderer shared with the CF edition handles
    it. Inputs that are not purely node links, or carry no HTTP(S)
    endpoint, keep the backend path unchanged."""
    parts = [p.strip() for p in (items or "").split("|") if p.strip()]
    if not parts:
        return None
    # WireGuard/WARP (.conf block, wireguard:// link, YAML node)
    # and MASQUE YAML nodes also render locally: the delegated
    # backend cannot parse them, the native renderer can.
    low = (items or "").lower()
    has_wg = ("[interface]" in low or "type: wireguard" in low
              or "type: masque" in low
              or "endpoint_pub_key" in low)
    has_http = False
    for p in parts:
        if "[interface]" in p.lower():
            continue
        n = parse_uri(p)
        if not n:
            if has_wg:
                continue
            return None
        if n.get("type") == "http":
            has_http = True
        if n.get("type") == "wireguard":
            has_wg = True
    if not (has_http or has_wg):
        return None
    import subprocess
    here = os.path.dirname(os.path.abspath(__file__))
    script = os.path.join(here, "textchain.js")
    candidates = [os.path.join(here, "tools", "node", "bin", "node"),
                  os.path.join(here, "..", "tools", "node", "bin",
                               "node"),
                  "node"]
    if os.environ.get("NODE_BIN"):
        candidates.insert(0, os.environ["NODE_BIN"])
    node = next((c for c in candidates
                 if c == "node" or os.path.exists(c)), None)
    if node is None or not os.path.exists(script):
        return None
    plain = _apply_xhttp_policy(gather(items, sink), target,
                                xhttp_packet)
    r = subprocess.run(
        [node, script],
        input=json.dumps({"target": target, "plain": plain}),
        capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise ValueError(r.stderr.strip() or "text render failed")
    return (r.stdout, "text/plain; charset=utf-8")


def merge_clash(entry_items, exit_items, origin=None, sink=None,
                xhttp_packet=False):
    body, ctype = _merge_clash_impl(entry_items, exit_items, origin,
                                    sink, xhttp_packet)
    return _materialize(body, origin), ctype


def _merge_clash_impl(entry_items, exit_items, origin=None,
                      sink=None, xhttp_packet=False):
    import yaml
    STAGE["cur"] = "entry-convert"
    ey = yaml.safe_load(sub_convert("clash", entry_items, sink,
                                    xhttp_packet))
    STAGE["cur"] = "exit-convert"
    xy = yaml.safe_load(sub_convert("clash", exit_items, sink,
                                    xhttp_packet))
    STAGE["cur"] = "merge"
    if not isinstance(ey, dict) or not isinstance(xy, dict):
        raise ValueError("转换失败")
    eprox, xprox = ey.get("proxies") or [], xy.get("proxies") or []
    # Chain pools never contain built-in endpoints: a converted
    # config's direct / reject entries are configuration artifacts,
    # not nodes — as exits they would break the two-hop lock (an
    # exit picked as DIRECT leaves the chain at the entry side),
    # and as entries they silently degrade the chain to one hop.
    eprox = [p for p in eprox
             if str(p.get("type") or "").lower() not in ("direct", "reject")]
    xprox = [p for p in xprox
             if str(p.get("type") or "").lower() not in ("direct", "reject")]
    if not eprox or not xprox:
        raise ValueError("入口或出口没有可用节点")
    built = _own_clash_chain(eprox, xprox, origin)
    if built is not None:
        print("chain target=clash path=own", flush=True)
        return (_finish_chain_clash(built[0]), built[1])
    scripted = _clashbase_chain(eprox, xprox)
    if scripted is not None:
        print("chain target=clash path=scripted", flush=True)
        return (_finish_chain_clash(scripted[0]), scripted[1])
    _en0, _xn0 = _dedupe_chain_names([p["name"] for p in eprox],
                                     [p["name"] for p in xprox])
    emap = {p["name"]: n for p, n in zip(eprox, _en0)}
    xmap = {p["name"]: n for p, n in zip(xprox, _xn0)}
    newprox = []
    for p in eprox:
        p = dict(p)
        p["name"] = emap[p["name"]]
        newprox.append(p)
    for p in xprox:
        p = dict(p)
        p["name"] = xmap[p["name"]]
        p["dialer-proxy"] = ENTRY_AUTO
        newprox.append(_masque_chain_exit(p))
    groups = []
    for g in xy.get("proxy-groups") or []:
        if g.get("name") == OLD_AUTO:
            continue
        g = dict(g)
        members = [xmap.get(m, m) for m in g.get("proxies") or []]
        g["proxies"] = [m for m in members if m != OLD_AUTO]
        if g.get("default-selected") in xmap:
            g["default-selected"] = xmap[g["default-selected"]]
        groups.append(g)
    # Every selector offers the chain landing group as a choice
    # (默认代理 is then moved to it first by the mark pass);
    # AdBlock / 远控工具 / 直连 keep their special-purpose shape.
    for g in groups:
        if (g.get("type") == "select"
                and g.get("name") not in ("AdBlock", "远控工具", "直连")
                and EXIT_AUTO not in g["proxies"]):
            g["proxies"].append(EXIT_AUTO)
    # Chain failover tuning (2026-10-29): 60s interval and lazy
    # off so dead nodes are found within a minute, but tolerance
    # stays 100ms and per-node timeout 5000ms — two-hop checks
    # jitter too much for tighter switching (client-side logs,
    # AngelaMihomo chain fix, same day). Forced recheck after
    # 3 failures.
    urltest = {"type": "url-test", "url": TEST_URL, "interval": 180,
               "tolerance": 200,
               "lazy": False,
               "timeout": 5000,
               "max-failed-times": 3,
               "empty-fallback": "REJECT"}
    _en = [emap[p["name"]] for p in eprox]
    _xn = [xmap[p["name"]] for p in xprox]
    groups.append({"name": ENTRY_AUTO, "type": "select",
                   "empty-fallback": "REJECT",
                   "proxies": [ENTRY_AUTO_SUB] + _en})
    groups.append({"name": ENTRY_AUTO_SUB, "proxies": _en,
                   "hidden": True, **urltest})
    groups.append({"name": EXIT_AUTO, "type": "select",
                   "empty-fallback": "REJECT",
                   "proxies": [EXIT_AUTO_SUB] + _xn})
    groups.append({"name": EXIT_AUTO_SUB, "proxies": _xn,
                   "hidden": True, **urltest})
    groups = _align_fallback_clash(groups, _en)
    # Fail closed on every group this path ships: a group whose
    # members empty at runtime must never fall back to the core's
    # COMPATIBLE (=DIRECT) default (T573 V3).
    for g in groups:
        if isinstance(g, dict):
            g.setdefault("empty-fallback", "REJECT")
    # Leak prevention + direct-routing pack, prepended (first match wins):
    # WebRTC STUN rejected; LAN/private endpoints go DIRECT (the
    # skeleton's CN rules also apply; these take priority). Public-DNS
    # endpoints are NOT direct-routed here: foreign resolvers ride
    # the proxy like on the main paths (T573 V3 — the prepended
    # PUBDNS direct pack contradicted the skeleton baseline).
    pack = []
    if CLASHBASE:
        pack += CLASHBASE["block_webrtc"] + CLASHBASE["block_quic"]
    else:
        pack += [
            "DOMAIN-KEYWORD,stun,REJECT",
            "DST-PORT,3478,REJECT",
            "DST-PORT,19302,REJECT",
        ]
    pack += [
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "DOMAIN-SUFFIX,lan,DIRECT",
        "DOMAIN-SUFFIX,local,DIRECT",
        "DOMAIN-SUFFIX,home.arpa,DIRECT",
    ]
    pack.append("DST-PORT,53,REJECT")
    xy["rules"] = pack + list(xy.get("rules") or [])
    # The pool replacement below must not orphan group members: the
    # skeleton's built-in specials (the 🇨🇳 直连 direct nodes behind
    # the 直连 group) live in xy's own proxy list, not in the chain
    # pools. Carry over every original proxy a surviving group still
    # references, so no member dangles (T573 V3).
    _known = {p.get("name") for p in newprox}
    _referenced = set()
    for g in groups:
        if isinstance(g, dict):
            _referenced.update(
                m for m in (g.get("proxies") or []) if isinstance(m, str))
    for p in xy.get("proxies") or []:
        if (isinstance(p, dict) and p.get("name") in _referenced
                and p.get("name") not in _known):
            newprox.append(p)
            _known.add(p.get("name"))
    xy["proxies"] = newprox
    xy["proxy-groups"] = groups
    # The skeleton ships no DNS section; add a leak-proof one (fake-ip,
    # rules-following resolution, CN domains to CN resolvers).
    if CLASHBASE:
        xy["dns"] = CLASHBASE["dns"]
        xy["hosts"] = CLASHBASE["hosts"]
        xy["sniffer"] = CLASHBASE["sniffer"]
        providers = dict(xy.get("rule-providers") or {})
        providers.update(CLASHBASE["providers"])
        xy["rule-providers"] = providers
    else:
        xy["dns"] = CLASH_DNS
    _mark_chain_groups_clash(xy)
    return (yaml.safe_dump(xy, allow_unicode=True, sort_keys=False),
            "text/yaml; charset=utf-8")


# ---------------------------------------------------------------- short links
# Generated subscription URLs used to embed the original entry/exit
# subscription URLs (tokens included) in plaintext. A short link keeps
# only an opaque code in the URL; the mapping lives server-side in
# links.json next to this file (mode 0600).
LINKS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "links.json")
_LINKS_LOCK = threading.Lock()
_LINK_ALPHABET = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _load_links():
    try:
        with open(LINKS_PATH, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_links(links):
    tmp = LINKS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(links, f, ensure_ascii=False)
    os.replace(tmp, LINKS_PATH)
    try:
        os.chmod(LINKS_PATH, 0o600)
    except Exception:
        pass


def _clean_sub_name(raw):
    """Sanitize a user-chosen subscription display name: it travels
    in response headers, so strip control characters and quotes,
    collapse whitespace, cap the length."""
    s = re.sub(r'[\x00-\x1f\x7f"]+', " ", str(raw or ""))
    s = re.sub(r"\s+", " ", s).strip()
    return s[:80] or None


def _name_headers(name):
    """(Content-Disposition, profile-title) values for a
    subscription name, or (None, None). Clients name the imported
    profile from one of these two headers."""
    if not name:
        return None, None
    disp = "attachment; filename*=UTF-8''" + urllib.parse.quote(
        name, safe="")
    title = "base64:" + base64.b64encode(
        name.encode("utf-8")).decode("ascii")
    return disp, title

def _clean_expire(raw):
    """Parse a hand-filled expiry for self-built sources: a
    YYYY-MM-DD date (the day counts in full, Beijing time) or raw
    epoch seconds. Returns 0 when unparseable."""
    if raw is None:
        return 0
    s = str(raw).strip()
    if not s:
        return 0
    if s.isdigit() and 9 <= len(s) <= 10:
        return int(s)
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})$", s)
    if not m:
        return 0
    import datetime as _dt
    try:
        d = _dt.datetime(int(m.group(1)), int(m.group(2)),
                         int(m.group(3)), 23, 59, 59,
                         tzinfo=_dt.timezone(_dt.timedelta(hours=8)))
    except ValueError:
        return 0
    return int(d.timestamp())


def _clean_traffic(raw):
    """Parse a user-typed traffic amount ("100", "100G", "1.5TB",
    "500M") into total bytes. Bare numbers are GB; decimal units.
    Returns 0 when unparseable or not positive."""
    if raw is None:
        return 0
    s = str(raw).strip().upper().replace(",", "").replace(" ", "")
    if not s:
        return 0
    mult = 1000 ** 3
    for suf, m in (("TB", 1000 ** 4), ("T", 1000 ** 4),
                   ("GB", 1000 ** 3), ("G", 1000 ** 3),
                   ("MB", 1000 ** 2), ("M", 1000 ** 2),
                   ("KB", 1000), ("K", 1000), ("B", 1)):
        if s.endswith(suf):
            s = s[: -len(suf)]
            mult = m
            break
    try:
        v = float(s)
    except ValueError:
        return 0
    if v <= 0:
        return 0
    return int(v * mult)


def _userinfo_header(total_bytes):
    """subscription-userinfo header value for a stored traffic
    total; clients render it as the plan's traffic quota."""
    if not total_bytes:
        return None
    return f"upload=0; download=0; total={int(total_bytes)}"


# Usage relay (mirror of the CF edition): source subscriptions
# answer with a subscription-userinfo header of their own; the
# counters of every source fetched during one conversion accumulate
# into a sink and are re-served on the converted subscription, so
# clients show the real used amount instead of a permanent zero. A
# manually stored traffic total overrides the relayed total; the
# expiry is the earliest source expiry.
def _parse_userinfo(h):
    if not h:
        return None
    out = {"upload": 0, "download": 0, "total": 0, "expire": 0}
    any_ = False
    for part in str(h).split(";"):
        m = re.match(
            r"\s*(upload|download|total|expire)\s*=\s*(\d+)\s*$",
            part)
        if m:
            out[m.group(1)] = int(m.group(2))
            any_ = True
    return out if any_ else None


def _new_ui_sink():
    return {"upload": 0, "download": 0, "total": 0, "expire": 0,
            "seen": False}


def _ui_accumulate(sink, h):
    if sink is None:
        return
    ui = _parse_userinfo(h)
    if not ui:
        return
    sink["upload"] += ui["upload"]
    sink["download"] += ui["download"]
    sink["total"] += ui["total"]
    if ui["expire"] and (not sink["expire"]
                         or ui["expire"] < sink["expire"]):
        sink["expire"] = ui["expire"]
    sink["seen"] = True


def _userinfo_from_sink(sink, manual_total, manual_used=0,
                        manual_expire=0):
    seen = bool(sink and sink.get("seen"))
    if seen:
        total = manual_total or sink["total"]
        expire = sink.get("expire") or manual_expire or 0
        h = (f"upload={sink['upload']}; "
             f"download={sink['download']}; total={int(total)}")
        if expire:
            h += f"; expire={int(expire)}"
        return h
    # No relayed counters (link-only sources report none): the
    # hand-filled figures are served as-is — used as the download
    # counter against the hand-filled total, plus the hand-filled
    # expiry — so a self-built subscription still shows its usage
    # and deadline in the client. With only a used amount, it
    # doubles as the total so the number renders at all.
    used = manual_used or 0
    total = manual_total or used
    expire = manual_expire or 0
    if not total and not used and not expire:
        return None
    h = f"upload=0; download={int(used)}; total={int(total)}"
    if expire:
        h += f"; expire={int(expire)}"
    return h



def _same_payload(a, b):
    return (isinstance(a, dict) and isinstance(b, dict)
            and a.get("kind") == b.get("kind")
            and a.get("entry") == b.get("entry")
            and a.get("exit") == b.get("exit")
            and a.get("url") == b.get("url"))


_CODE_CHARS = ("abcdefghijklmnopqrstuvwxyz"
               "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")


def _valid_code(code):
    # User-chosen codes accept the full ASCII letter/digit set (the
    # random generator's alphabet is narrower on purpose, dropping
    # look-alike characters, but users will type 0/1/i/l/o).
    return (3 <= len(code) <= 32
            and all(ch in _CODE_CHARS for ch in code))


def _store_link(record, want_code=None, force=False):
    """Store a link record and return its code. With want_code, the
    caller-chosen code is used: returns it when free or already bound
    to the same payload, and None when taken by a different payload —
    unless force is set (the user confirmed the overwrite), in which
    case the code is rebound to the new payload in place and the
    subscription address stays the same. Without want_code, an
    existing code for the same payload is reused (the target format
    is NOT part of a link's identity; the /m/ vs /s/ path letter
    picks it at fetch time), else a random code is generated."""
    def stamp(rec, keep=None):
        # Mirror the CF edition: a record carries its creation time
        # (shown by the overwrite ask as 生成于 <date>); a forced
        # rebind keeps the original stamp, as the CF UPDATE leaves
        # created_at untouched.
        out = dict(rec)
        out["created"] = (keep or {}).get("created") or (
            datetime.datetime.now(datetime.timezone.utc)
            .isoformat().replace("+00:00", "Z"))
        return out

    with _LINKS_LOCK:
        links = _load_links()
        if want_code:
            rec = links.get(want_code)
            if rec is not None:
                if _same_payload(rec, record):
                    dirty = False
                    if (record.get("name")
                            and rec.get("name") != record["name"]):
                        rec["name"] = record["name"]
                        dirty = True
                    if (record.get("traffic")
                            and rec.get("traffic")
                            != record["traffic"]):
                        rec["traffic"] = record["traffic"]
                        dirty = True
                    if (record.get("used")
                            and rec.get("used") != record["used"]):
                        rec["used"] = record["used"]
                        dirty = True
                    if (record.get("expire")
                            and rec.get("expire")
                            != record["expire"]):
                        rec["expire"] = record["expire"]
                        dirty = True
                    if (record.get("xpacket")
                            and rec.get("xpacket")
                            != record["xpacket"]):
                        rec["xpacket"] = record["xpacket"]
                        dirty = True
                    if dirty:
                        _save_links(links)
                    return want_code
                if not force:
                    return None
            links[want_code] = stamp(record, rec)
            _save_links(links)
            return want_code
        for code, rec in links.items():
            if _same_payload(rec, record):
                dirty = False
                if (record.get("name")
                        and rec.get("name") != record["name"]):
                    rec["name"] = record["name"]
                    dirty = True
                if (record.get("traffic")
                        and rec.get("traffic") != record["traffic"]):
                    rec["traffic"] = record["traffic"]
                    dirty = True
                if (record.get("used")
                        and rec.get("used") != record["used"]):
                    rec["used"] = record["used"]
                    dirty = True
                if (record.get("expire")
                        and rec.get("expire") != record["expire"]):
                    rec["expire"] = record["expire"]
                    dirty = True
                if (record.get("xpacket")
                        and rec.get("xpacket") != record["xpacket"]):
                    rec["xpacket"] = record["xpacket"]
                    dirty = True
                if dirty:
                    _save_links(links)
                return code
        while True:
            code = "".join(secrets.choice(_LINK_ALPHABET)
                           for _ in range(10))
            if code not in links:
                break
        links[code] = stamp(record)
        _save_links(links)
        return code


def _detect_client_format(ua):
    """Map a fetching client's User-Agent to the subscription
    format it consumes, for the adaptive /c/ link. Only
    unambiguous clients are mapped; anything else returns ""
    and /c/ falls back to the format stored on the record."""
    ua = ua or ""
    if re.search(r"sing-box|\bSFI\b|\bSFA\b|\bSFM\b", ua, re.I):
        return "singbox"
    if re.search(r"surge", ua, re.I):
        return "surge"
    if re.search(r"loon", ua, re.I):
        return "loon"
    if re.search(r"quantumult", ua, re.I):
        return "quanx"
    if re.search(r"v2ray", ua, re.I):
        return "v2ray"
    if re.search(r"clash|mihomo|stash", ua, re.I):
        return "clash"
    return ""


def _get_link(code):
    with _LINKS_LOCK:
        return _load_links().get(code)


# --------------------------------------------------------------------- page
LOGO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96" role="img" aria-label="Subscription Converter">
  <defs>
    <linearGradient id="g" x1="0" y1="1" x2="1" y2="0">
      <stop offset="0" stop-color="#2dd4bf"/>
      <stop offset="1" stop-color="#3b82f6"/>
    </linearGradient>
  </defs>
  <rect x="4" y="4" width="88" height="88" rx="22" fill="url(#g)"/>
  <path d="M31 63 C31 33 65 63 65 33" fill="none" stroke="#ffffff" stroke-width="6.5" stroke-linecap="round"/>
  <circle cx="31" cy="63" r="7.5" fill="#ffffff"/>
  <circle cx="65" cy="33" r="7.5" fill="none" stroke="#ffffff" stroke-width="5"/>
  <circle cx="65" cy="33" r="2.2" fill="#ffffff"/>
</svg>"""

PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>订阅转换</title>
<link rel="icon" type="image/svg+xml" href="/logo.svg">
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{font-family:Inter,system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;background:#060809;color:#eef6f5;margin:0;padding:24px 16px 40px}
.wrap{max-width:600px;margin:0 auto}
h1{font-size:31px;font-weight:800;letter-spacing:.05em;text-align:center;margin:0 0 8px;background:linear-gradient(90deg,#2dd4bf,#3b82f6);-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{color:#a3bab5;font-size:14px;margin:0;text-align:center}
.hero{text-align:center;margin:10px 0 22px}
.hero .logo{width:64px;height:64px}
.hero-badge{display:inline-block;font-size:11px;letter-spacing:.28em;color:#5eead4;border:1px solid rgba(45,212,191,.45);background:rgba(20,184,166,.10);padding:5px 12px 5px 15px;border-radius:999px;margin-bottom:14px}
.hero::after{content:"";display:block;width:64px;height:3px;border-radius:2px;margin:16px auto 0;background:linear-gradient(90deg,#2dd4bf,#3b82f6)}
.card{background:#0c1113;border:1px solid #1f2a2f;border-radius:12px;padding:16px;margin-bottom:16px}
.card h2{font-size:15px;margin:0 0 10px;color:#eef6f5}
.restore{display:flex;gap:8px}
.restore input{flex:1}
.tabs{display:flex;gap:8px;margin-bottom:16px}
.tabs button{flex:1;padding:11px;border:1px solid #31424a;border-radius:10px;background:#11181b;color:#c3d2d0;font-size:15px;cursor:pointer}
.tabs button.on{background:linear-gradient(135deg,#14b8a6,#2563eb);color:#fff;border-color:#14b8a6}
label{display:block;margin:16px 0 6px;color:#c3d2d0;font-size:14px}
label:first-of-type{margin-top:4px}
select,textarea,input{width:100%;padding:10px;border-radius:8px;border:1px solid #31424a;background:#11181b;color:#eef6f5;font-size:15px}
select,textarea,input{transition:box-shadow .3s ease,border-color .3s ease}
select:focus,textarea:focus,input:focus{outline:none;border-color:#14b8a6;box-shadow:0 0 0 1.5px #14b8a6,0 0 0 6px rgba(20,184,166,.15)}
textarea{resize:vertical;font-family:inherit;line-height:1.5}
.ta-wrap{position:relative}
.clear{position:absolute;top:6px;right:6px;padding:3px 10px;border:1px solid #31424a;border-radius:6px;background:#162024;color:#a3bab5;font-size:12px;cursor:pointer}
.go{margin-top:18px;width:100%;padding:13px;border:0;border-radius:10px;background:linear-gradient(135deg,#14b8a6,#2563eb);color:#fff;font-size:16px;cursor:pointer}
.go:disabled{opacity:.55;cursor:wait}
.err{display:none;color:#ef4444;font-size:14px;margin-top:10px}
.ok{display:none;color:#22c55e;font-size:14px;margin-top:10px}
.out{margin-top:18px;display:none}
.link-row{background:#11181b;border:1px solid #1f2a2f;border-radius:10px;padding:12px;margin-top:10px}
.link-row .tag{font-size:12px;color:#2dd4bf;margin-bottom:6px}
.link-row .u{word-break:break-all;font-size:13px;color:#eef6f5;font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.link-row .ops{display:flex;gap:8px;margin-top:10px}
.link-row .ops button,.link-row .ops a{flex:1;padding:9px;border:0;border-radius:8px;background:#1b272c;color:#eef6f5;font-size:14px;text-align:center;text-decoration:none;cursor:pointer}
.link-row .ops a.imp{background:linear-gradient(135deg,#14b8a6,#2563eb);color:#fff}
.note{color:#a3bab5;font-size:13px;margin-top:10px;line-height:1.6}
/* Lucian UX/UI Prompt #008, #244, #434, #438 · MIT License */
@keyframes ux-shake{15%,85%{transform:translateX(-2px)}30%,70%{transform:translateX(5px)}45%,55%{transform:translateX(-7px)}}
.is-bad{box-shadow:0 0 0 1.5px #ef4444,0 0 0 6px rgba(239,68,68,.14)!important;border-color:#ef4444!important;animation:ux-shake .45s cubic-bezier(.36,.07,.19,.97)}
#secN.is-busy textarea,#secN.is-busy select,#secN.is-busy input,#secC.is-busy textarea,#secC.is-busy select,#secC.is-busy input{opacity:.55;pointer-events:none}
.go{position:relative}
.go .go-l{display:block;transition:opacity .22s ease,filter .22s ease,transform .3s ease}
.go[data-s="busy"] .go-l,.go[data-s="ok"] .go-l{opacity:0;filter:blur(4px);transform:scale(.92)}
.go-sp{position:absolute;left:50%;top:50%;width:22px;height:22px;margin:-11px 0 0 -11px;border-radius:50%;border:2.5px solid rgba(255,255,255,.28);border-top-color:#fff;opacity:0;pointer-events:none;animation:ux-spin .75s linear infinite;transition:opacity .2s ease}
@keyframes ux-spin{to{transform:rotate(360deg)}}
.go[data-s="busy"] .go-sp{opacity:1;transition-delay:.15s}
.go-ck{position:absolute;left:50%;top:50%;width:22px;height:22px;margin:-11px 0 0 -11px;fill:none;stroke:#fff;stroke-width:2.8;stroke-linecap:round;stroke-linejoin:round;opacity:0;transform:scale(.4);pointer-events:none;transition:opacity .2s ease,transform .4s cubic-bezier(.34,1.6,.5,1)}
.go-ck path{stroke-dasharray:20;stroke-dashoffset:20;transition:stroke-dashoffset .38s ease .12s}
.go[data-s="ok"]{background:#10b981;animation:ux-pop .5s cubic-bezier(.34,1.7,.5,1)}
@keyframes ux-pop{40%{transform:scale(1.03)}}
.go[data-s="ok"] .go-ck{opacity:1;transform:none}
.go[data-s="ok"] .go-ck path{stroke-dashoffset:0}
.go-ring{position:absolute;inset:0;border-radius:inherit;box-shadow:0 0 0 2px #10b981;opacity:0;pointer-events:none}
.go[data-s="ok"] .go-ring{animation:ux-ring .7s ease .1s}
@keyframes ux-ring{0%{opacity:.7;transform:scale(1)}100%{opacity:0;transform:scale(1.12)}}
.link-row .ops button.cp{display:flex;align-items:center;justify-content:center;gap:6px}
.cp-ic{position:relative;width:16px;height:16px;flex:none}
.cp-ic svg{position:absolute;inset:0;width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round;transition:opacity .25s ease,transform .5s cubic-bezier(.34,1.45,.64,1)}
.cp-ic .cp-ok{opacity:0;transform:scale(.4) rotate(-30deg)}
.cp-ic .cp-ok path{stroke-width:2.6;stroke-dasharray:22;stroke-dashoffset:22;transition:stroke-dashoffset .4s ease .1s}
button.cp.is-copied{background:rgba(16,185,129,.22)!important;color:#4ade80!important}
button.cp.is-copied .cp-i{opacity:0;transform:scale(.4) rotate(30deg)}
button.cp.is-copied .cp-ok{opacity:1;transform:none}
button.cp.is-copied .cp-ok path{stroke-dashoffset:0}
@media (prefers-reduced-motion: reduce){.is-bad,.go[data-s="ok"],.go[data-s="ok"] .go-ring{animation:none}.go-sp{animation-duration:1.4s}}
.hide{display:none}
footer{color:#5d726d;font-size:13px;margin-top:24px;line-height:1.6}
footer a{color:#5eead4}
.updatenote{display:flex;gap:10px;align-items:center;background:rgba(20,184,166,.12);border:1px solid rgba(45,212,191,.45);color:#eef6f5;border-radius:10px;padding:10px 12px;margin-bottom:14px;font-size:14px}
.updatenote a{color:#5eead4}
.updatenote button{margin-left:auto;background:#1b272c;color:#eef6f5;border:0;border-radius:8px;padding:6px 12px;cursor:pointer}
/* 结构层 (2.2): 双列 — 主表单左, 恢复卡右轨 */
.wrap{max-width:860px}
.wrap>.card{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;padding:12px 16px;margin-bottom:16px}
.wrap>.card h2{margin:0;font-size:14px;white-space:nowrap}
.wrap>.card .restore{flex:1;min-width:220px}
.wrap>.card .err,.wrap>.card .ok{flex-basis:100%;margin-top:2px}
</style>
</head>
<body>
<div class="wrap">
<div id="updatenote" class="hide"></div>
<div id="fillnote" class="hide"></div>
<header class="hero">
<img class="logo" src="/logo.svg" alt="Subscription Converter">
<div class="hero-badge">SUBSCRIPTION CONVERTER · VPS端</div>
<h1>订阅转换</h1>
<p class="sub">把节点、订阅转成客户端能直接用的订阅链接，支持普通转换与链式代理。</p>
<p class="note" style="text-align:center">支持输入：Shadowsocks、VMess、VLESS、Trojan、Hysteria2、TUIC、AnyTLS、Snell、GOST Relay、HTTP(S) 端点、WireGuard / WARP（.conf 或 wireguard:// 链接）、MASQUE（Mihomo YAML 节点或 WARP MASQUE 账号 JSON，仅输出 Mihomo）；也可整块粘贴 Clash YAML、sing-box JSON、base64 订阅。Quantumult X 不支持 WireGuard / MASQUE。</p>
</header>

<div class="card">
<h2>已有短链？恢复上次的填写</h2>
<div class="restore">
<input id="rcode" placeholder="粘贴短码或完整链接">
<button class="go" style="margin-top:0;width:auto;padding:10px 18px" onclick="restore()">恢复</button>
</div>
<div class="err" id="rerr">没找到这个短码</div>
<div class="ok" id="rok">已恢复到下方表单，可修改后重新生成</div>
</div>

<div class="tabs">
<button id="tabN" class="on" onclick="mode('n')">普通转换</button>
<button id="tabC" onclick="mode('c')">链式代理</button>
</div>

<div id="secN">
<label>节点 / 订阅（每行一个，可任意混填）</label>
<div class="ta-wrap"><textarea id="u" rows="6" placeholder="ss://...&#10;trojan://...&#10;https://订阅地址"></textarea><button class="clear" onclick="clr('u')">清空</button></div>
<label>目标格式</label>
<select id="t">
<option value="clash">Clash / Mihomo</option>
<option value="singbox">sing-box</option>
<option value="v2ray">V2Ray</option>
<option value="surge">Surge</option>
<option value="loon">Loon</option>
<option value="quanx">Quantumult X</option>
</select>
<label>自定义后缀（可选，不填则随机）</label>
<input id="codeN" placeholder="如 home，只用字母、数字、-、_">
<label>订阅名（可选，导入客户端时显示的名字）</label>
<input id="nameN" placeholder="如 UR丹佛">
<label>流量（可选，填总量，客户端里会显示额度）</label>
<input id="trafficN" placeholder="如 100G、1TB、500M，不填单位按 GB">
<label>已用（可选，源订阅报不出用量时手填，客户端里显示已用多少）</label>
<input id="usedN" placeholder="如 20G，不填单位按 GB">
<label>到期（可选，自建订阅自己填，客户端里显示到期日）</label>
<input type="date" id="expireN">
<label><input type="checkbox" id="xpacketN" style="width:auto"> xhttp stream 模式自动改 packet-up（服务端在 Cloudflare 边缘之后时 stream 模式会卡死，勾选即同意自动改）</label>
<button class="go" id="goN" data-s="idle" onclick="genN()"><span class="go-l">生成转换链接</span><i class="go-sp" aria-hidden="true"></i><svg class="go-ck" viewBox="0 0 24 24" aria-hidden="true"><path d="m5.5 12.5 4.5 4.5 8.5-9.5"/></svg><i class="go-ring" aria-hidden="true"></i></button>
<div class="err" id="errN"></div>
<div class="out" id="outN"></div>
</div>

<div id="secC" class="hide">
<label>入口（每行一个，可混填节点与订阅）</label>
<div class="ta-wrap"><textarea id="ein" rows="4" placeholder="链的第一站，如日本入口节点或入口订阅"></textarea><button class="clear" onclick="clr('ein')">清空</button></div>
<label>出口（每行一个，可混填节点与订阅）</label>
<div class="ta-wrap"><textarea id="eout" rows="4" placeholder="链的第二站，如美国出口节点或出口订阅"></textarea><button class="clear" onclick="clr('eout')">清空</button></div>
<label>目标格式</label>
<select id="tc">
<option value="singbox">sing-box</option>
<option value="clash">Mihomo / Clash</option>
<option value="surge">Surge</option>
<option value="loon">Loon</option>
<option value="quanx">Quantumult X</option>
</select>
<label>自定义后缀（可选，不填则随机）</label>
<input id="codeC" placeholder="如 chain，只用字母、数字、-、_">
<label>订阅名（可选，导入客户端时显示的名字）</label>
<input id="nameC" placeholder="如 UR丹佛">
<label>流量（可选，填总量，客户端里会显示额度）</label>
<input id="trafficC" placeholder="如 100G、1TB、500M，不填单位按 GB">
<label>已用（可选，源订阅报不出用量时手填，客户端里显示已用多少）</label>
<input id="usedC" placeholder="如 20G，不填单位按 GB">
<label>到期（可选，自建订阅自己填，客户端里显示到期日）</label>
<input type="date" id="expireC">
<label><input type="checkbox" id="xpacketC" style="width:auto"> xhttp stream 模式自动改 packet-up（服务端在 Cloudflare 边缘之后时 stream 模式会卡死，勾选即同意自动改）</label>
<button class="go" id="goC" data-s="idle" onclick="genC()"><span class="go-l">生成链式订阅链接</span><i class="go-sp" aria-hidden="true"></i><svg class="go-ck" viewBox="0 0 24 24" aria-hidden="true"><path d="m5.5 12.5 4.5 4.5 8.5-9.5"/></svg><i class="go-ring" aria-hidden="true"></i></button>
<div class="err" id="errC"></div>
<div class="out" id="outC"></div>
<p class="note">生成的链接可直接当订阅地址填进客户端，每次更新都会重新按入口到出口串好。短链里的字母代表格式：/m/ Mihomo、/s/ sing-box、/v/ V2Ray、/g/ Surge、/l/ Loon、/q/ Quantumult X，同一个码改字母就能切换格式，不用重新生成；/c/ 是自适应链接：按来取订阅的客户端自动出对应格式，认不出时按生成时选的格式出。</p>
<p class="note">链式边界明示：链式全程入口到出口，IPv4 不绕入口。Loon 必须选「⛓ 链式代理」才是真链式，单独选「链式落地」会绕过入口、只走出口单跳。V2Ray 分享链接表达不了链式，/v/ 链式链接降级为出口节点的明文链接集，入口不参与。纯 IPv6 的 WireGuard 出口（allowed-ips 仅 IPv6 或隧道地址仅 IPv6）会自动带 NAT64 段：DNS 查询发往 Google / Cloudflare 公共 DNS64，IPv4 目标经出口侧第三方 NAT64 网关翻译，网关可见连接元数据（目标地址与时序）；非 WireGuard 的纯 IPv6 出口不带此段，IPv4 不通且不回落入口，IP 字面量 IPv4 也不通。关闭 NAT64：删掉出口节点上的 dns / remote-dns-resolve 与 64:ff9b::/96 规则及 allowed-ips 条目，或换双栈 WireGuard 出口。</p>
</div>

<footer>这是 VPS端：运行在你自己的 VPS 上，订阅内容只保存在这台服务器，不经过任何第三方。<br>v1.3.32 · 仓库 <a href="https://github.com/dukangalex/subscription-chain-converter" target="_blank" rel="noopener">GitHub</a> · 频道 <a href="https://t.me/AngelaNexus" target="_blank" rel="noopener">Telegram @AngelaNexus</a></footer>
</div>
<script>
function $(id){return document.getElementById(id)}
function mode(m){
  $("secN").className = m==="n" ? "" : "hide";
  $("secC").className = m==="c" ? "" : "hide";
  $("tabN").className = m==="n" ? "on" : "";
  $("tabC").className = m==="c" ? "on" : "";
}
function clr(id){$(id).value="";$(id).focus()}
function lines(id){
  return $(id).value.split(/\n+/).map(function(s){return s.trim()}).filter(function(s){return s.length>0});
}
function itemsOf(id){
  var t=$(id).value.trim();
  if(t && (t.charAt(0)==="{" || /(^|\n)\s*proxies\s*:/.test(t) || /\[interface\]/i.test(t))) return [t];
  return lines(id);
}
function showErr(id,msg){var e=$(id);e.textContent=msg;e.style.display="block"}
function hideErr(id){$(id).style.display="none"}
function extractCode(s){
  s=(s||"").trim();
  if(!s) return "";
  s=s.split(/[?#]/)[0];
  var parts=s.split("/").filter(function(p){return p.length>0});
  return parts.length?parts[parts.length-1]:"";
}
function fmtExpire(ts){var d=new Date((+ts+8*3600)*1000);function p(n){return (n<10?"0":"")+n}return d.getUTCFullYear()+"-"+p(d.getUTCMonth()+1)+"-"+p(d.getUTCDate())}
function fmtTraffic(b){var u=["B","KB","MB","GB","TB"],i=0;b=+b||0;while(b>=1000&&i<4){b/=1000;i++}return (Math.round(b*10)/10)+u[i]}
function restore(){
  var code=extractCode($("rcode").value);
  $("rerr").style.display="none";$("rok").style.display="none";
  if(!code){$("rerr").style.display="block";flagField($("rcode"),true);return}
  fetch("/api/link/"+encodeURIComponent(code)).then(function(r){
    if(!r.ok) throw new Error("nf");
    return r.json();
  }).then(function(rec){
    if(rec.kind==="chain"){
      mode("c");
      $("ein").value=(rec.entry||"").split("|").join("\n");
      $("eout").value=(rec.exit||"").split("|").join("\n");
      if(rec.target) $("tc").value=rec.target;
      $("codeC").value=code;
      if(rec.name) $("nameC").value=rec.name;
      if(rec.traffic) $("trafficC").value=fmtTraffic(rec.traffic);
      if(rec.used) $("usedC").value=fmtTraffic(rec.used);
      if(rec.expire) $("expireC").value=fmtExpire(rec.expire);
      if(rec.xpacket) $("xpacketC").checked=true;
    }else{
      mode("n");
      $("u").value=(rec.url||"").split("|").join("\n");
      if(rec.target) $("t").value=rec.target;
      $("codeN").value=code;
      if(rec.name) $("nameN").value=rec.name;
      if(rec.traffic) $("trafficN").value=fmtTraffic(rec.traffic);
      if(rec.used) $("usedN").value=fmtTraffic(rec.used);
      if(rec.expire) $("expireN").value=fmtExpire(rec.expire);
      if(rec.xpacket) $("xpacketN").checked=true;
    }
    $("rok").style.display="block";
  }).catch(function(){
    $("rerr").style.display="block";flagField($("rcode"),true);
  });
}
function copyText(btn,txt){
  function done(){btn.classList.add("is-copied");var tx=btn.querySelector(".cp-tx");if(tx)tx.textContent="已复制";setTimeout(function(){btn.classList.remove("is-copied");if(tx)tx.textContent="复制链接"},1800)}
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(txt).then(done).catch(function(){fallback()});
  }else{fallback()}
  function fallback(){
    var ta=document.createElement("textarea");
    ta.value=txt;document.body.appendChild(ta);ta.select();
    try{document.execCommand("copy");done()}catch(e){}
    document.body.removeChild(ta);
  }
}
function linkRow(tag,url,imp){
  var row=document.createElement("div");row.className="link-row";
  var t=document.createElement("div");t.className="tag";t.textContent=tag;row.appendChild(t);
  var u=document.createElement("div");u.className="u";u.textContent=url;row.appendChild(u);
  var ops=document.createElement("div");ops.className="ops";
  var cp=document.createElement("button");cp.className="cp";cp.innerHTML="<span class=\"cp-ic\"><svg class=\"cp-i\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><rect x=\"8.5\" y=\"8.5\" width=\"11\" height=\"11\" rx=\"2.5\"/><path d=\"M15.5 8.5V6.5a2 2 0 0 0-2-2h-7a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h2\"/></svg><svg class=\"cp-ok\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M5.5 12.5l4.2 4.2L18.5 8\"/></svg></span><span class=\"cp-tx\">复制链接</span>";
  cp.onclick=function(){copyText(cp,url)};
  ops.appendChild(cp);
  var op=document.createElement("button");op.textContent="打开链接";
  op.onclick=function(){location.href=url};
  ops.appendChild(op);
  if(imp){
    var a=document.createElement("a");a.className="imp";a.textContent=imp.label;a.href=imp.href;
    ops.appendChild(a);
  }
  row.appendChild(ops);
  return row;
}
function render(outId,rows,note){
  var out=$(outId);out.innerHTML="";
  rows.forEach(function(r){out.appendChild(linkRow(r.tag,r.url,r.imp))});
  if(note){
    var n=document.createElement("div");n.className="note";n.textContent=note;out.appendChild(n);
  }
  out.style.display="block";
}
function shorten(body){
  return fetch("/shorten",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)})
    .then(function(r){return r.text().then(function(t){return {ok:r.ok,status:r.status,text:t}})});
}
function countItems(s){return (s||"").split("|").filter(function(x){return x.trim().length>0}).length}
function firstHostOf(s){
  var f=((s||"").split("|")[0]||"").split("#")[0];
  var m=f.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/(?:[^@/?#]*@)?([^/:?#]+)/);
  return m?m[1]:f.slice(0,40);
}
function describeOld(code,rec){
  var head="后缀「"+code+"」是你之前生成过的一条";
  var tail="要继续用这个后缀，就点「继续用这个后缀」：会用这次填写的内容更新它，订阅地址保持不变，已经导入的客户端不用改，下次更新就会拿到新内容。不想用就换个后缀，你之前的链接不受影响。";
  if(!rec) return head+"链接。"+tail;
  var kind=rec.kind==="chain"?"链式代理":"普通转换";
  var bits=[];
  if(rec.kind==="chain"){
    bits.push("入口 "+countItems(rec.entry)+" 条、出口 "+countItems(rec.exit)+" 条");
  }else{
    bits.push("共 "+countItems(rec.url)+" 条输入");
    var h=firstHostOf(rec.url); if(h) bits.push("第一条来自 "+h);
  }
  if(rec.created) bits.push("生成于 "+String(rec.created).slice(0,10));
  return head+kind+"链接（"+bits.join("，")+"）。"+tail;
}
function askOverwrite(sec,code,retry,codeInputId){
  var out=$(sec==="N"?"outN":"outC");out.innerHTML="";
  var box=document.createElement("div");box.className="link-row";
  var t=document.createElement("div");t.className="tag";t.textContent="这个后缀已经有你的一条链接了";box.appendChild(t);
  var u=document.createElement("div");u.className="u";u.style.fontFamily="inherit";u.textContent="正在读取这条旧链接的内容…";box.appendChild(u);
  var ops=document.createElement("div");ops.className="ops";
  var b1=document.createElement("button");b1.textContent="继续用这个后缀";b1.onclick=function(){retry()};
  var b2=document.createElement("button");b2.textContent="换个后缀";b2.onclick=function(){out.style.display="none";var i=$(codeInputId);i.focus();i.select();showErr(sec==="N"?"errN":"errC","已取消。换个后缀会生成新地址，你之前的链接不受影响")};
  ops.appendChild(b1);ops.appendChild(b2);box.appendChild(ops);out.appendChild(box);out.style.display="block";
  fetch("/api/link/"+encodeURIComponent(code)).then(function(r){return r.ok?r.json():null}).then(function(rec){u.textContent=describeOld(code,rec)}).catch(function(){u.textContent=describeOld(code,null)});
}
var RM=window.matchMedia("(prefers-reduced-motion: reduce)").matches;
function goState(btn,s){btn.dataset.s=s;if(s==="busy"){btn.setAttribute("aria-busy","true")}else{btn.removeAttribute("aria-busy")}}
function flagField(el,jump){
  if(!el)return;
  el.classList.remove("is-bad");void el.offsetWidth;el.classList.add("is-bad");
  if(jump){el.scrollIntoView({behavior:RM?"auto":"smooth",block:"center"});
  setTimeout(function(){try{el.focus({preventScroll:true})}catch(e){el.focus()}},RM?0:280)}
  el.addEventListener("input",function h(){el.classList.remove("is-bad");el.removeEventListener("input",h)});
}
function clearFlags(sec){Array.prototype.forEach.call(sec.querySelectorAll(".is-bad"),function(x){x.classList.remove("is-bad")})}
function genN(){attemptN(false)}
function attemptN(force){
  var it=itemsOf("u");hideErr("errN");clearFlags($("secN"));
  if(!it.length){showErr("errN","先粘贴节点或订阅链接");flagField($("u"),true);return}
  var tg=$("t").value, cd=$("codeN").value.trim(), nm=$("nameN").value.trim(), tf=$("trafficN").value.trim(), ud=$("usedN").value.trim(), ex=$("expireN").value, xp=$("xpacketN").checked;
  var body={target:tg,url:it.join("|")}; if(cd)body.code=cd; if(force)body.force=true; if(nm)body.name=nm; if(tf)body.traffic=tf; if(ud)body.used=ud; if(ex)body.expire=ex; if(xp)body.xhttp_packet=1;
  var btn=$("goN");btn.disabled=true;goState(btn,"busy");$("secN").classList.add("is-busy");
  shorten(body).then(function(res){
    if(res.ok){goState(btn,"ok");
      var url=res.text.trim(), code=extractCode(url);
      if(code){
        var rows=[
          {tag:"自适应（推荐）",url:location.origin+"/c/"+code},
          {tag:"Mihomo",url:location.origin+"/m/"+code,imp:{label:"一键导入 Clash",href:"clash://install-config?url="+encodeURIComponent(location.origin+"/m/"+code)}},
          {tag:"sing-box",url:location.origin+"/s/"+code,imp:{label:"一键导入 sing-box",href:"sing-box://import-remote-profile?url="+encodeURIComponent(location.origin+"/s/"+code)}},
          {tag:"V2Ray",url:location.origin+"/v/"+code},
          {tag:"Surge",url:location.origin+"/g/"+code},
          {tag:"Loon",url:location.origin+"/l/"+code},
          {tag:"Quantumult X",url:location.origin+"/q/"+code}
        ];
        render("outN",rows,force?"已用原后缀更新：订阅地址没有变，客户端下次更新就会拿到新内容":"短链里的字母代表格式：/m/ Mihomo、/s/ sing-box、/v/ V2Ray、/g/ Surge、/l/ Loon、/q/ Quantumult X，同一个码改字母就能切换格式，不用重新生成；/c/ 是自适应链接：按来取订阅的客户端自动出对应格式，认不出时按生成时选的格式出。");
      }else{
        render("outN",[{tag:"订阅链接",url:url}],force?"已用原后缀更新：订阅地址没有变，客户端下次更新就会拿到新内容":"");
      }
    }else if(cd){
      if(res.status===409&&!force){askOverwrite("N",cd,function(){attemptN(true)},"codeN")}else{showErr("errN",res.text||"生成失败");if(cd&&res.status===400)flagField($("codeN"),true)}
    }else{
      var base=(tg==="clash"||tg==="singbox")?"/conv":"/sub";
      var u2=location.origin+base+"?target="+tg+"&url="+encodeURIComponent(it.join("|"))+(nm?"&name="+encodeURIComponent(nm):"")+(tf?"&traffic="+encodeURIComponent(tf):"")+(ud?"&used="+encodeURIComponent(ud):"")+(ex?"&expire="+encodeURIComponent(ex):"")+(xp?"&xhttp_packet=1":"");
      render("outN",[{tag:"订阅链接（长链接）",url:u2}],"短链服务暂不可用，已生成长链接");
    }
  }).catch(function(){
    if(cd){showErr("errN","生成失败，请稍后再试")}
    else{
      var base=(tg==="clash"||tg==="singbox")?"/conv":"/sub";
      var u2=location.origin+base+"?target="+tg+"&url="+encodeURIComponent(it.join("|"))+(nm?"&name="+encodeURIComponent(nm):"")+(tf?"&traffic="+encodeURIComponent(tf):"")+(ud?"&used="+encodeURIComponent(ud):"")+(ex?"&expire="+encodeURIComponent(ex):"")+(xp?"&xhttp_packet=1":"");
      render("outN",[{tag:"订阅链接（长链接）",url:u2}],"短链服务暂不可用，已生成长链接");
    }
  }).finally(function(){
    if(btn.dataset.s==="ok"){setTimeout(function(){goState(btn,"idle");btn.disabled=false;$("secN").classList.remove("is-busy")},RM?350:1000)}
    else{goState(btn,"idle");btn.disabled=false;$("secN").classList.remove("is-busy")}
  });
}
function genC(){attemptC(false)}
function attemptC(force){
  var a=itemsOf("ein"), b=itemsOf("eout");hideErr("errC");clearFlags($("secC"));
  if(!a.length||!b.length){showErr("errC","入口和出口都要填");if(!a.length)flagField($("ein"),true);else if(!b.length)flagField($("eout"),true);if(!a.length&&!b.length)flagField($("eout"),false);return}
  var tg=$("tc").value, cd=$("codeC").value.trim(), nm=$("nameC").value.trim(), tf=$("trafficC").value.trim(), ud=$("usedC").value.trim(), ex=$("expireC").value, xp=$("xpacketC").checked;
  var body={target:tg,entry:a.join("|"),exit:b.join("|")}; if(cd)body.code=cd; if(force)body.force=true; if(nm)body.name=nm; if(tf)body.traffic=tf; if(ud)body.used=ud; if(ex)body.expire=ex; if(xp)body.xhttp_packet=1;
  var btn=$("goC");btn.disabled=true;goState(btn,"busy");$("secC").classList.add("is-busy");
  shorten(body).then(function(res){
    if(res.ok){goState(btn,"ok");
      var url=res.text.trim(), code=extractCode(url);
      if(code){
        var rows=[
          {tag:"自适应（推荐）",url:location.origin+"/c/"+code},
          {tag:"Mihomo",url:location.origin+"/m/"+code,imp:{label:"一键导入 Clash",href:"clash://install-config?url="+encodeURIComponent(location.origin+"/m/"+code)}},
          {tag:"sing-box",url:location.origin+"/s/"+code,imp:{label:"一键导入 sing-box",href:"sing-box://import-remote-profile?url="+encodeURIComponent(location.origin+"/s/"+code)}},
          {tag:"Surge",url:location.origin+"/g/"+code},
          {tag:"Loon",url:location.origin+"/l/"+code},
          {tag:"Quantumult X",url:location.origin+"/q/"+code}
        ];
        render("outC",rows,force?"已用原后缀更新：订阅地址没有变，客户端下次更新就会拿到新内容":"");
      }else{
        render("outC",[{tag:"订阅链接",url:url}],force?"已用原后缀更新：订阅地址没有变，客户端下次更新就会拿到新内容":"");
      }
    }else if(cd){
      if(res.status===409&&!force){askOverwrite("C",cd,function(){attemptC(true)},"codeC")}else{showErr("errC",res.text||"生成失败");if(cd&&res.status===400)flagField($("codeC"),true)}
    }else{
      var u2=location.origin+"/chain?target="+tg+"&entry="+encodeURIComponent(a.join("|"))+"&exit="+encodeURIComponent(b.join("|"))+(nm?"&name="+encodeURIComponent(nm):"")+(tf?"&traffic="+encodeURIComponent(tf):"")+(ud?"&used="+encodeURIComponent(ud):"")+(ex?"&expire="+encodeURIComponent(ex):"")+(xp?"&xhttp_packet=1":"");
      render("outC",[{tag:"订阅链接（长链接）",url:u2}],"短链服务暂不可用，已生成长链接");
    }
  }).catch(function(){
    if(cd){showErr("errC","生成失败，请稍后再试")}
    else{
      var u2=location.origin+"/chain?target="+tg+"&entry="+encodeURIComponent(a.join("|"))+"&exit="+encodeURIComponent(b.join("|"))+(nm?"&name="+encodeURIComponent(nm):"")+(tf?"&traffic="+encodeURIComponent(tf):"")+(ud?"&used="+encodeURIComponent(ud):"")+(ex?"&expire="+encodeURIComponent(ex):"")+(xp?"&xhttp_packet=1":"");
      render("outC",[{tag:"订阅链接（长链接）",url:u2}],"短链服务暂不可用，已生成长链接");
    }
  }).finally(function(){
    if(btn.dataset.s==="ok"){setTimeout(function(){goState(btn,"idle");btn.disabled=false;$("secC").classList.remove("is-busy")},RM?350:1000)}
    else{goState(btn,"idle");btn.disabled=false;$("secC").classList.remove("is-busy")}
  });
}

// Update check: compare the version published in the repo's VERSION
// file with the one built into this page; prompt only when newer.
// The result is cached for a day; dismissing hides that version.
(function(){
  var CURVER="1.3.32";
  var REPO="https://github.com/dukangalex/subscription-chain-converter";
  var KEY="conv_update_check";
  function ver(s){return String(s||"").trim().replace(/^v/,"").split(".").map(function(x){return parseInt(x,10)||0})}
  function newer(a,b){var x=ver(a),y=ver(b);for(var k=0;k<3;k++){if((x[k]||0)!==(y[k]||0))return (x[k]||0)>(y[k]||0)}return false}
  var store=null; try{store=JSON.parse(localStorage.getItem(KEY)||"null")}catch(e){}
  function save(o){try{localStorage.setItem(KEY,JSON.stringify(o))}catch(e){}}
  function show(v){
    if(store&&store.dismissed===v)return;
    var bar=$("updatenote"); if(!bar)return;
    bar.innerHTML="";
    var s=document.createElement("span");s.textContent="有新版本 v"+v+" 可用（当前 v"+CURVER+"）。";bar.appendChild(s);
    var a=document.createElement("a");a.href=REPO;a.target="_blank";a.rel="noopener";a.textContent="去仓库查看更新";bar.appendChild(a);
    var x=document.createElement("button");x.textContent="知道了";
    x.onclick=function(){bar.className="hide";save({v:v,at:Date.now(),dismissed:v})};
    bar.appendChild(x);bar.className="updatenote";
  }
  if(store&&store.v&&newer(store.v,CURVER)&&(Date.now()-(store.at||0)<86400000))show(store.v);
  fetch("https://raw.githubusercontent.com/dukangalex/subscription-chain-converter/main/VERSION")
    .then(function(r){return r.ok?r.text():null})
    .then(function(t){
      if(!t)return;
      var v=t.trim().split(/\s+/)[0];
      if(!/^v?\d+\.\d+\.\d+$/.test(v))return;
      save({v:v,at:Date.now(),dismissed:store?store.dismissed:null});
      if(newer(v,CURVER))show(v);
    }).catch(function(){});
})();

</script>
</body>
</html>
""".encode("utf-8")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/plain; charset=utf-8",
              name=None, userinfo=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        disp, title = _name_headers(name)
        if disp:
            self.send_header("Content-Disposition", disp)
            self.send_header("profile-title", title)
        if userinfo:
            self.send_header("subscription-userinfo", userinfo)
        # Browser-based converter frontends call this backend cross-origin.
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/shorten":
            try:
                n = int(self.headers.get("Content-Length") or 0)
                data = (json.loads(self.rfile.read(n).decode("utf-8"))
                        if n > 0 else {})
                if not isinstance(data, dict):
                    raise ValueError("bad body")
            except Exception:
                return self._send(400, "bad request")
            target = str(data.get("target") or "")
            sub_name = _clean_sub_name(data.get("name"))
            entry = str(data.get("entry") or "")
            exit_ = str(data.get("exit") or "")
            items = str(data.get("url") or "")
            want = str(data.get("code") or "").strip()
            if want and not _valid_code(want):
                return self._send(
                    400, "自定义后缀只能用字母、数字、-、_，长度 3 到 32")
            if entry or exit_:
                if (target not in _CHAIN_TARGETS
                        or not entry or not exit_):
                    return self._send(400, "bad request")
                record = {"kind": "chain", "target": target,
                          "entry": entry, "exit": exit_}
            elif items and target:
                record = {"kind": "conv", "target": target, "url": items}
            else:
                return self._send(400, "bad request")
            if sub_name:
                record["name"] = sub_name
            traffic = _clean_traffic(data.get("traffic"))
            if traffic:
                record["traffic"] = traffic
            used_amt = _clean_traffic(data.get("used"))
            if used_amt:
                record["used"] = used_amt
            expire_ts = _clean_expire(data.get("expire"))
            if expire_ts:
                record["expire"] = expire_ts
            if data.get("xhttp_packet") in (1, "1", True):
                record["xpacket"] = 1
            code = _store_link(record, want or None,
                               data.get("force") is True)
            if code is None:
                return self._send(409, "这个后缀已被占用，换一个试试")
            host = self.headers.get("Host", "")
            p = {"clash": "m", "singbox": "s"}.get(target)
            if p:
                return self._send(200, f"https://{host}/{p}/{code}")
            return self._send(200, f"https://{host}/c/{code}")
        return self._send(404, "not found")

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        _host = self.headers.get("Host") or ""
        origin = ("https://" + _host) if _host else None
        if u.path in ("/", "/index.html"):
            return self._send(200, PAGE, "text/html; charset=utf-8")
        if u.path.startswith("/api/link/"):
            # Saved-config restore, mirroring the CF edition: hand the
            # stored record back as JSON so the page can refill its
            # form (and describe the old link in the overwrite ask).
            code = urllib.parse.unquote(
                u.path[len("/api/link/"):]).strip("/")
            rec = _get_link(code) if code else None
            if not rec:
                return self._send(404, "link not found")
            return self._send(200, json.dumps(rec),
                              "application/json; charset=utf-8")
        if u.path.startswith("/rules/"):
            rel = urllib.parse.unquote(u.path[len("/rules/"):])
            try:
                allowed = _manifest_dsts()
            except Exception:
                allowed = set()
            if rel not in allowed:
                return self._send(404, "not found")
            try:
                with open(os.path.join(_RULES_DIR, rel), "rb") as f:
                    data = f.read()
            except Exception:
                return self._send(404, "not found")
            return self._send(200, data, "application/octet-stream")
        _fmt = {"c": None, "m": "clash", "s": "singbox", "g": "surge",
                "l": "loon", "q": "quanx", "v": "v2ray"}
        if (len(u.path) > 3 and u.path[0] == "/" and u.path[2] == "/"
                and u.path[1] in _fmt):
            code = u.path[3:].strip("/")
            rec = _get_link(code) if code else None
            if not rec:
                return self._send(404, "link not found")
            # The path letter picks the output format (m = Mihomo /
            # clash, s = sing-box, g = Surge, l = Loon,
            # q = Quantumult X, v = V2Ray). /c/ is the adaptive
            # link: it serves the format the fetching client
            # identifies as (User-Agent), falling back to the
            # format the link was created with.
            want = _fmt[u.path[1]]
            if want is None:
                want = (_detect_client_format(
                            self.headers.get("User-Agent"))
                        or rec.get("target") or "")
            if rec.get("kind") == "chain":
                STAGE["cur"] = "start"
                sink = _new_ui_sink()
                try:
                    if want == "singbox":
                        body, ctype = merge_singbox(
                            rec["entry"], rec["exit"], origin, sink,
                            bool(rec.get("xpacket")))
                    elif want == "clash":
                        body, ctype = merge_clash(
                            rec["entry"], rec["exit"], origin, sink,
                            bool(rec.get("xpacket")))
                    else:
                        body, ctype = merge_text_chain(
                            want, rec["entry"], rec["exit"], sink,
                            bool(rec.get("xpacket")))
                except Exception as e:
                    import sys
                    print(f"chain error via short link "
                          f"stage={STAGE['cur']} err={e!r}",
                          file=sys.stderr, flush=True)
                    return self._send(
                        502, f"chain generate failed at {STAGE['cur']}: {e}")
                return self._send(200, body, ctype,
                                  name=rec.get("name"), userinfo=_userinfo_from_sink(sink, rec.get("traffic"), rec.get("used"), rec.get("expire")))
            target = want
            items = rec.get("url") or ""
            if target in ("singbox", "clash") and items:
                sink = _new_ui_sink()
                try:
                    body, ctype = build_config(
                        target, items, origin, sink,
                        bool(rec.get("xpacket")))
                except Exception as e:
                    return self._send(502, f"convert failed: {e}")
                return self._send(200, body, ctype,
                                  name=rec.get("name"), userinfo=_userinfo_from_sink(sink, rec.get("traffic"), rec.get("used"), rec.get("expire")))
            if items:
                sink = _new_ui_sink()
                try:
                    local = _plain_text_local(
                        target, items, sink,
                        bool(rec.get("xpacket")))
                except Exception as e:
                    return self._send(502, f"convert failed: {e}")
                if local:
                    return self._send(200, local[0], local[1],
                                      name=rec.get("name"), userinfo=_userinfo_from_sink(sink, rec.get("traffic"), rec.get("used"), rec.get("expire")))
            try:
                q = urllib.parse.urlencode({"target": target, "url": items})
                req = urllib.request.Request(
                    CONVERTER_BASE + "/sub?" + q,
                    headers={"User-Agent": BROWSER_UA})
                with urllib.request.urlopen(req, timeout=60) as r:
                    return self._send(r.status, r.read(),
                                      r.headers.get("Content-Type",
                                                    "text/plain"),
                                      name=rec.get("name"), userinfo=_userinfo_from_sink(None, rec.get("traffic"), rec.get("used"), rec.get("expire")))
            except urllib.error.HTTPError as e:
                return self._send(e.code, e.read())
            except Exception as e:
                return self._send(502, f"backend proxy failed: {e}")
        if u.path == "/logo.svg":
            return self._send(200, LOGO_SVG, "image/svg+xml")
        if u.path == "/version":
            try:
                req = urllib.request.Request(CONVERTER_BASE + "/version")
                with urllib.request.urlopen(req, timeout=10) as r:
                    return self._send(200, r.read())
            except Exception:
                return self._send(200, "subconverter v0.9.0 backend")
        if u.path == "/sub":
            qs = urllib.parse.parse_qs(u.query)
            target = (qs.get("target") or [""])[0]
            items = (qs.get("url") or [""])[0]
            sub_name = _clean_sub_name((qs.get("name") or [""])[0])
            sub_traffic = _clean_traffic((qs.get("traffic") or [""])[0])
            sub_used = _clean_traffic((qs.get("used") or [""])[0])
            sub_expire = _clean_expire((qs.get("expire") or [""])[0])
            sub_packet = (qs.get("xhttp_packet") or [""])[0] == "1"
            sink = _new_ui_sink()
            if target in ("singbox", "clash") and items:
                try:
                    body, ctype = build_config(target, items, origin,
                                               sink, sub_packet)
                except Exception as e:
                    return self._send(502, f"convert failed: {e}")
                return self._send(200, body, ctype, name=sub_name, userinfo=_userinfo_from_sink(sink, sub_traffic, sub_used, sub_expire))
            if items:
                try:
                    local = _plain_text_local(target, items, sink,
                                              sub_packet)
                except Exception as e:
                    return self._send(502, f"convert failed: {e}")
                if local:
                    return self._send(200, local[0], local[1],
                                      name=sub_name, userinfo=_userinfo_from_sink(sink, sub_traffic, sub_used, sub_expire))
            try:
                req = urllib.request.Request(
                    CONVERTER_BASE + self.path,
                    headers={"User-Agent": self.headers.get(
                        "User-Agent", BROWSER_UA)})
                with urllib.request.urlopen(req, timeout=60) as r:
                    return self._send(r.status, r.read(),
                                      r.headers.get("Content-Type",
                                                    "text/plain"))
            except urllib.error.HTTPError as e:
                return self._send(e.code, e.read())
            except Exception as e:
                return self._send(502, f"backend proxy failed: {e}")
        if u.path == "/conv":
            qs = urllib.parse.parse_qs(u.query)
            target = (qs.get("target") or [""])[0]
            items = (qs.get("url") or [""])[0]
            sub_name = _clean_sub_name((qs.get("name") or [""])[0])
            sub_traffic = _clean_traffic((qs.get("traffic") or [""])[0])
            sub_used = _clean_traffic((qs.get("used") or [""])[0])
            sub_expire = _clean_expire((qs.get("expire") or [""])[0])
            sub_packet = (qs.get("xhttp_packet") or [""])[0] == "1"
            if target not in ("singbox", "clash") or not items:
                return self._send(400, "bad request")
            sink = _new_ui_sink()
            try:
                body, ctype = build_config(target, items, origin, sink,
                                           sub_packet)
            except Exception as e:
                import sys
                print(f"conv error target={target} err={e!r}",
                      file=sys.stderr, flush=True)
                return self._send(502, f"convert failed: {e}")
            return self._send(200, body, ctype, name=sub_name, userinfo=_userinfo_from_sink(sink, sub_traffic, sub_used, sub_expire))
        if u.path == "/chain":
            qs = urllib.parse.parse_qs(u.query)
            target = (qs.get("target") or [""])[0]
            entry = (qs.get("entry") or [""])[0]
            exit_ = (qs.get("exit") or [""])[0]
            sub_name = _clean_sub_name((qs.get("name") or [""])[0])
            sub_traffic = _clean_traffic((qs.get("traffic") or [""])[0])
            sub_used = _clean_traffic((qs.get("used") or [""])[0])
            sub_expire = _clean_expire((qs.get("expire") or [""])[0])
            sub_packet = (qs.get("xhttp_packet") or [""])[0] == "1"
            if target not in _CHAIN_TARGETS or not entry or not exit_:
                return self._send(400, "bad request")
            STAGE["cur"] = "start"
            sink = _new_ui_sink()
            try:
                if target == "singbox":
                    body, ctype = merge_singbox(entry, exit_, origin,
                                                sink, sub_packet)
                elif target == "clash":
                    body, ctype = merge_clash(entry, exit_, origin,
                                              sink, sub_packet)
                else:
                    body, ctype = merge_text_chain(target, entry, exit_,
                                                   sink, sub_packet)
            except Exception as e:
                import sys
                print(f"chain error target={target} stage={STAGE['cur']} err={e!r}",
                      file=sys.stderr, flush=True)
                return self._send(502, f"chain generate failed at {STAGE['cur']}: {e}")
            return self._send(200, body, ctype, name=sub_name, userinfo=_userinfo_from_sink(sink, sub_traffic, sub_used, sub_expire))
        return self._send(404, "not found")


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PAGE_PORT), H).serve_forever()
