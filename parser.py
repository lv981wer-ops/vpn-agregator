import base64, json
from urllib.parse import urlparse, parse_qs, unquote


def _q(query):
    return {k: v[0] for k, v in parse_qs(query).items()}


def parse_uri(uri: str):
    uri = uri.strip()
    if not uri or "://" not in uri:
        return None
    scheme = uri.split("://", 1)[0].lower()
    try:
        if scheme == "vmess":                 return _vmess(uri)
        if scheme == "vless":                 return _vless(uri)
        if scheme == "trojan":                return _trojan(uri)
        if scheme == "ss":                    return _ss(uri)
        if scheme in ("hysteria2", "hy2"):    return _hysteria2(uri)
        if scheme == "tuic":                  return _tuic(uri)
        if scheme == "wireguard":             return _wireguard(uri)
        if scheme in ("socks", "socks5"):     return _socks(uri)
    except Exception:
        return None
    return None


def _vless(uri):
    p = urlparse(uri)
    if not p.hostname: return None
    return {"protocol": "vless", "raw": uri,
            "address": p.hostname, "port": p.port or 443,
            "uuid": unquote(p.username or ""),
            "params": _q(p.query)}


def _vmess(uri):
    j = json.loads(base64.b64decode(uri[8:]).decode("utf-8", "replace"))
    return {"protocol": "vmess", "raw": uri,
            "address": j["add"], "port": int(j.get("port", 443)),
            "uuid": j["id"], "params": j}


def _trojan(uri):
    p = urlparse(uri)
    if not p.hostname: return None
    return {"protocol": "trojan", "raw": uri,
            "address": p.hostname, "port": p.port or 443,
            "password": unquote(p.username or ""),
            "params": _q(p.query)}


def _ss(uri):
    body = uri[5:].split("#", 1)[0].split("?", 1)[0]
    userinfo, hostport = body.rsplit("@", 1)
    if ":" not in userinfo:
        pad = "=" * (-len(userinfo) % 4)
        userinfo = base64.urlsafe_b64decode(userinfo + pad).decode()
    method, password = userinfo.split(":", 1)
    if hostport.startswith("["):
        host, port = hostport[1:].rsplit("]:", 1)
    else:
        host, port = hostport.rsplit(":", 1)
    return {"protocol": "ss", "raw": uri,
            "address": host, "port": int(port),
            "method": method, "password": password, "params": {}}


def _hysteria2(uri):
    body = uri.split("://", 1)[1]
    p = urlparse("https://" + body)
    return {"protocol": "hysteria2", "raw": uri,
            "address": p.hostname, "port": p.port or 443,
            "password": unquote(p.username or ""),
            "params": _q(p.query)}


def _tuic(uri):
    body = uri.split("://", 1)[1]
    p = urlparse("https://" + body)
    return {"protocol": "tuic", "raw": uri,
            "address": p.hostname, "port": p.port or 443,
            "uuid": unquote(p.username or ""),
            "password": unquote(p.password or ""),
            "params": _q(p.query)}


def _wireguard(uri):
    body = uri.split("://", 1)[1]
    p = urlparse("https://" + body)
    q = _q(p.query)
    return {"protocol": "wireguard", "raw": uri,
            "address": p.hostname, "port": p.port or 51820,
            "private_key": unquote(p.username or ""),
            "public_key": q.get("publickey") or q.get("public_key") or "",
            "local_address": (q.get("address") or "10.0.0.2/32").split(","),
            "pre_shared_key": q.get("presharedkey") or q.get("pre_shared_key"),
            "mtu": int(q.get("mtu", 1280)),
            "params": q}


def _socks(uri):
    body = uri.split("://", 1)[1]
    p = urlparse("https://" + body)
    return {"protocol": "socks", "raw": uri,
            "address": p.hostname, "port": p.port or 1080,
            "username": unquote(p.username or ""),
            "password": unquote(p.password or ""),
            "params": _q(p.query)}
