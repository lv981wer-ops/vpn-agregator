import json, os, socket, subprocess, tempfile, time, requests

TEST_URL  = "http://www.gstatic.com/generate_204"
SPEED_URL = "http://speed.cloudflare.com/__down?bytes={bytes}"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _tls(p, default_sni):
    tls = {"enabled": True}
    tls["server_name"] = p.get("sni") or p.get("peer") or p.get("host") or default_sni
    if str(p.get("allowInsecure") or p.get("insecure") or "0").lower() in ("1", "true"):
        tls["insecure"] = True
    if p.get("fp"):
        tls["utls"] = {"enabled": True, "fingerprint": p["fp"]}
    if p.get("security") == "reality":
        tls["reality"] = {"enabled": True,
                          "public_key": p.get("pbk", ""),
                          "short_id": p.get("sid", "")}
    return tls


def _transport(p):
    net = (p.get("type") or p.get("net") or "tcp").lower()
    if net in ("", "tcp", "raw"):
        return None
    if net == "ws":
        t = {"type": "ws", "path": p.get("path") or "/"}
        if p.get("host"):
            t["headers"] = {"Host": p["host"]}
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": p.get("serviceName") or ""}
    if net in ("http", "h2"):
        t = {"type": "http", "path": p.get("path") or "/"}
        if p.get("host"):
            t["host"] = [p["host"]]
        return t
    return None


def _outbound(c):
    proto = c["protocol"]
    addr, port = c["address"], int(c["port"])
    p = c.get("params", {})

    if proto == "vless":
        ob = {"type": "vless", "tag": "proxy",
              "server": addr, "server_port": port, "uuid": c["uuid"]}
        if p.get("flow"): ob["flow"] = p["flow"]
        if p.get("security") in ("tls", "reality"):
            ob["tls"] = _tls(p, addr)
        tr = _transport(p)
        if tr: ob["transport"] = tr
        return ob

    if proto == "vmess":
        ob = {"type": "vmess", "tag": "proxy",
              "server": addr, "server_port": port, "uuid": c["uuid"],
              "alter_id": int(p.get("aid", 0)),
              "security": p.get("scy", "auto")}
        if p.get("tls"):
            ob["tls"] = {"enabled": True,
                         "server_name": p.get("sni") or p.get("host") or addr}
        tr = _transport(p)
        if tr: ob["transport"] = tr
        return ob

    if proto == "trojan":
        ob = {"type": "trojan", "tag": "proxy",
              "server": addr, "server_port": port,
              "password": c["password"], "tls": _tls(p, addr)}
        tr = _transport(p)
        if tr: ob["transport"] = tr
        return ob

    if proto == "ss":
        return {"type": "shadowsocks", "tag": "proxy",
                "server": addr, "server_port": port,
                "method": c["method"], "password": c["password"]}

    if proto == "hysteria2":
        ob = {"type": "hysteria2", "tag": "proxy",
              "server": addr, "server_port": port,
              "password": c["password"], "tls": _tls(p, addr)}
        if p.get("obfs"):
            ob["obfs"] = {"type": p["obfs"],
                          "password": p.get("obfs-password", "")}
        return ob

    if proto == "tuic":
        ob = {"type": "tuic", "tag": "proxy",
              "server": addr, "server_port": port,
              "uuid": c["uuid"], "password": c["password"],
              "congestion_control": p.get("congestion_control", "bbr"),
              "udp_relay_mode": p.get("udp_relay_mode", "native"),
              "tls": _tls(p, addr)}
        if p.get("alpn"):
            ob["tls"]["alpn"] = p["alpn"].split(",")
        return ob

    if proto == "wireguard":
        ob = {"type": "wireguard", "tag": "proxy",
              "server": addr, "server_port": port,
              "local_address": c["local_address"],
              "private_key": c["private_key"],
              "peer_public_key": c["public_key"],
              "mtu": c["mtu"]}
        if c.get("pre_shared_key"):
            ob["pre_shared_key"] = c["pre_shared_key"]
        return ob

    if proto == "socks":
        ob = {"type": "socks", "tag": "proxy",
              "server": addr, "server_port": port, "version": "5"}
        if c.get("username"): ob["username"] = c["username"]
        if c.get("password"): ob["password"] = c["password"]
        return ob

    return None


def _wait_port(port, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def test_config(config, binary, timeout_s=3.0,
                do_speed=True, speed_bytes=2_000_000):
    ob = _outbound(config)
    if ob is None:
        return {"ok": False, "latency_ms": None,
                "speed_mbps": None, "error": "unsupported"}

    port = _free_port()
    cfg = {
        "log": {"level": "error"},
        "inbounds": [{"type": "http", "listen": "127.0.0.1",
                      "listen_port": port}],
        "outbounds": [ob],
    }
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)

    proc = None
    try:
        proc = subprocess.Popen(
            [binary, "run", "-c", path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if not _wait_port(port):
            return {"ok": False, "latency_ms": None,
                    "speed_mbps": None, "error": "start timeout"}

        proxies = {"http":  f"http://127.0.0.1:{port}",
                   "https": f"http://127.0.0.1:{port}"}

        t0 = time.time()
        try:
            r = requests.get(TEST_URL, proxies=proxies, timeout=timeout_s)
            if r.status_code not in (200, 204):
                return {"ok": False, "latency_ms": None, "speed_mbps": None,
                        "error": f"http {r.status_code}"}
            latency = round((time.time() - t0) * 1000, 1)
        except requests.RequestException as e:
            return {"ok": False, "latency_ms": None, "speed_mbps": None,
                    "error": type(e).__name__}

        speed_mbps = None
        if do_speed and speed_bytes > 0:
            try:
                url = SPEED_URL.format(bytes=speed_bytes)
                t0 = time.time()
                r = requests.get(url, proxies=proxies,
                                 timeout=timeout_s + 15, stream=True)
                received = 0
                for chunk in r.iter_content(chunk_size=65536):
                    if chunk:
                        received += len(chunk)
                dur = max(time.time() - t0, 0.001)
                speed_mbps = round((received * 8) / dur / 1_000_000, 2)
            except Exception:
                speed_mbps = 0.0

        return {"ok": True, "latency_ms": latency,
                "speed_mbps": speed_mbps, "error": None}
    finally:
        if proc:
            proc.terminate()
            try: proc.wait(timeout=2)
            except subprocess.TimeoutExpired: proc.kill()
        try: os.unlink(path)
        except OSError: pass
