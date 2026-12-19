import argparse, base64, logging, yaml
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import requests
from parser import parse_uri
from tester import test_config
from storage import Storage

from pathlib import Path

def load_sources(cfg):
    sources = list(cfg.get("sources", []))
    p = Path("sources.txt")
    if p.exists():
        for line in p.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                sources.append(line)
    return list(dict.fromkeys(sources))
  
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("agg")


def _try_b64(text: str):
    cleaned = "".join(text.split())
    if len(cleaned) < 4:
        return None
    cleaned += "=" * (-len(cleaned) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            out = decoder(cleaned).decode("utf-8", "strict")
            if "://" in out:
                return out
        except Exception:
            pass
    return None


def fetch(url: str):
    try:
        r = requests.get(url, timeout=15, headers={"User-Agent": "v2rayN/6.0"})
        r.raise_for_status()
        text = r.text.strip()
    except Exception as e:
        log.error(f"fetch {url}: {e}")
        return []

    for _ in range(2):
        decoded = _try_b64(text)
        if decoded and decoded != text:
            text = decoded
        else:
            break

    head = text.lstrip()[:20].lower()
    if head.startswith(("<!doctype", "<html", "{")):
        log.warning(f"source {url}: looks like HTML/JSON — skipping")
        return []

    return [l.strip() for l in text.splitlines() if l.strip()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.yaml")
    args = ap.parse_args()
    cfg = yaml.safe_load(open(args.config))

    uris = []
    for s in load_sources(cfg):
        got = fetch(s)
        log.info(f"source {s}: {len(got)} lines")
        uris.extend(got)
    uris = list(dict.fromkeys(uris))
    log.info(f"unique URIs: {len(uris)}")

    parsed = [(u, parse_uri(u)) for u in uris]
    parsed = [(u, c) for u, c in parsed if c]
    log.info(f"parsed: {len(parsed)}")

    if not parsed:
        log.warning("no parsed configs — aborting (keeping old sub)")
        return

    storage = Storage(cfg["output"]["state_db"])
    results = {}

    def _run(u, c):
        return test_config(
            c, cfg["testing"]["binary"],
            cfg["testing"]["timeout_ms"] / 1000,
            do_speed=cfg["testing"].get("speed_test", False),
            speed_bytes=cfg["testing"].get("speed_bytes", 0),
        )

    with ThreadPoolExecutor(max_workers=cfg["testing"]["concurrent"]) as ex:
        futs = {ex.submit(_run, u, c): (u, c) for u, c in parsed}
        for f in as_completed(futs):
            u, c = futs[f]
            try:
                res = f.result()
            except Exception as e:
                res = {"ok": False, "latency_ms": None,
                       "speed_mbps": None, "error": str(e)}
            storage.save(u, c, res)
            results[u] = res

    min_speed = float(cfg["testing"].get("min_speed_mbps") or 0)
    working = [u for u, r in results.items()
               if r["ok"] and (r.get("speed_mbps") or 0) >= min_speed]
    working.sort(key=lambda u: (
        -(results[u].get("speed_mbps") or 0),
        results[u].get("latency_ms") or 9e9,
    ))
    log.info(f"working: {len(working)} / {len(parsed)}")

    if not working:
        log.warning("no working configs — aborting (keeping old sub)")
        return

    out = Path(cfg["output"]["sub_file"])
    out.parent.mkdir(parents=True, exist_ok=True)
    merged = "\n".join(working)
    out.write_text(base64.b64encode(merged.encode()).decode())
    log.info(f"wrote {out} ({len(working)} configs)")


if __name__ == "__main__":
    main()
