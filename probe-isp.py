# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml"]
# ///
"""Isolated TCP tests: ISP SOCKS5 directly and behind VLESS; no system route changes.

uv run probe-isp.py [--refresh] [--tries 3]
Credentials: out/isp-test.json (server, server_port, username, password).
Results: out/isp-test-results.json; both files are excluded from Git.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time

import yaml

ROOT = Path(__file__).resolve().parent
IFACE = os.environ.get("IFACE", "en0")
TARGETS = {
    "neutral": "https://1.1.1.1/cdn-cgi/trace",
    "OpenAI": "https://chatgpt.com/cdn-cgi/trace",
    "Anthropic": "https://api.anthropic.com/cdn-cgi/trace",
}


def vless(p, tag):
    if p["type"] != "vless":
        raise ValueError("Only VLESS supported by this test")
    tls = {"enabled": bool(p.get("tls", True)),
           "server_name": p.get("servername", p["server"])}
    if p.get("client-fingerprint"):
        tls["utls"] = {"enabled": True, "fingerprint": p["client-fingerprint"]}
    if p.get("reality-opts"):
        r = p["reality-opts"]
        tls["reality"] = {"enabled": True, "public_key": r["public-key"],
                          "short_id": r.get("short-id", "")}
    result = {"type": "vless", "tag": tag, "server": p["server"],
              "server_port": int(p["port"]), "uuid": p["uuid"],
              "tls": tls, "bind_interface": IFACE}
    for src, dst in (("flow", "flow"), ("packet-encoding", "packet_encoding")):
        if p.get(src):
            result[dst] = p[src]
    if p.get("network") == "ws":
        ws = p["ws-opts"]
        result["transport"] = {"type": "ws", "path": ws.get("path", "/"),
                               "headers": ws.get("headers", {})}
        for src, dst in (("max-early-data", "max_early_data"),
                         ("early-data-header-name", "early_data_header_name")):
            if src in ws:
                result["transport"][dst] = ws[src]
    elif p.get("network", "tcp") != "tcp":
        raise ValueError("Unsupported VLESS transport")
    return result


def request(port, url, timeout):
    start = time.monotonic()
    proc = subprocess.run([
        "curl", "--silent", "--show-error", "--noproxy", "",
        "--max-time", str(timeout), "--socks5-hostname", f"127.0.0.1:{port}",
        "--write-out", "\nTEST_HTTP=%{http_code}", url,
    ], capture_output=True, text=True, timeout=timeout + 5)
    fields = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
    ip = fields.get("ip")
    try:
        ipaddress.ip_address(ip or "")
    except ValueError:
        ip = None
    return {"ok": proc.returncode == 0 and ip is not None,
            "ip": ip, "loc": fields.get("loc"), "colo": fields.get("colo"),
            "http": fields.get("TEST_HTTP"), "curl_exit": proc.returncode,
            "error": proc.stderr.strip()[:300],
            "seconds": round(time.monotonic() - start, 2)}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--refresh", action="store_true", help="fetch current provider subscriptions")
    ap.add_argument("--tries", type=int, default=3)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=18)
    ap.add_argument("--node", action="append", help="test only matching node names; repeatable")
    args = ap.parse_args()
    if not 1 <= args.tries <= 20:
        ap.error("tries must be 1..20")
    if not 1 <= args.workers <= 9 or not 1 <= args.timeout <= 60:
        ap.error("workers must be 1..9 and timeout 1..60")
    if not shutil.which("sing-box"):
        ap.error("sing-box is required")
    creds = json.loads((ROOT / "out/isp-test.json").read_text())
    if args.refresh:
        from build import blanc_servers, xeovo_servers
        try:
            by_id = xeovo_servers() | blanc_servers()
            proxies = [p for nodes in by_id.values() for p in nodes]
        except Exception as e:
            raise SystemExit(f"Subscription refresh failed ({type(e).__name__}); details hidden") from None
    else:
        proxies = yaml.safe_load((ROOT / "out/artem-personal.yml").read_text())["proxies"]
    wanted = ("blanc Алматы", "blanc Франкфурт-на-Майне", "blanc Нью-Йорк",
              "xeovo us-lv-GlobalCDN2")
    selected = []
    for name in wanted:
        if args.node and not any(n in name for n in args.node):
            continue
        match = next((p for p in proxies if name in p["name"] and p["type"] == "vless"), None)
        if match is None:
            raise SystemExit(f"Missing VLESS node: {name}")
        selected.append((name, match))
    outbounds, inbounds, rules, paths = [], [], [], []
    def add_path(name, tag):
        # Let the OS allocate an unused port; a concurrent process may still claim it before startup.
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        inbound = f"in{len(paths)}"
        inbounds.append({"type": "socks", "tag": inbound, "listen": "127.0.0.1", "listen_port": port})
        rules.append({"inbound": [inbound], "action": "route", "outbound": tag})
        paths.append((name, port))
    outbounds.append({"type": "socks", "tag": "isp-direct", "version": "5",
                      **creds, "bind_interface": IFACE})
    add_path("ISP directly", "isp-direct")
    for i, (name, p) in enumerate(selected):
        tag = f"vless{i}"
        outbounds.append(vless(p, tag))
        outbounds.append({"type": "socks", "tag": f"isp{i}", "version": "5",
                          **creds, "detour": tag})
        add_path(name + " baseline", tag)
        add_path(name + " -> ISP", f"isp{i}")
    config = {"log": {"level": "error"}, "dns": {"servers": [{"type": "local", "tag": "local"}]},
              "inbounds": inbounds, "outbounds": outbounds, "route": {"rules": rules}}
    def test_path(item):
        name, port = item
        results = {key: [request(port, url, args.timeout) for _ in range(args.tries)] for key, url in TARGETS.items()}
        for target, samples in results.items():
            ips = sorted({s["ip"] for s in samples if s["ip"]})
            print(f"{name} | {target}: {sum(s['ok'] for s in samples)}/{len(samples)}; "
                  f"IP={','.join(ips) or '-'}", flush=True)
        return {"path": name, "targets": results}
    with tempfile.TemporaryDirectory(prefix="isp-probe-") as tmp:
        cfg = Path(tmp) / "config.json"
        cfg.write_text(json.dumps(config))
        cfg.chmod(0o600)
        check = subprocess.run(["sing-box", "check", "-c", str(cfg)], capture_output=True, text=True)
        if check.returncode:
            # sing-box configuration errors do not contain credentials, but avoid echoing arbitrary config.
            raise SystemExit("sing-box rejected test configuration; no tests started")
        with (Path(tmp) / "sing-box.log").open("w+") as log:
            proc = subprocess.Popen(["sing-box", "run", "-c", str(cfg)], stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 10
                for _, port in paths:
                    while True:
                        if proc.poll() is not None or time.monotonic() > deadline:
                            raise SystemExit("Test listeners failed to start")
                        with socket.socket() as s:
                            if s.connect_ex(("127.0.0.1", port)) == 0:
                                break
                        time.sleep(.1)
                with ThreadPoolExecutor(max_workers=args.workers) as pool:
                    results = list(pool.map(test_path, paths))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            log.seek(0)
            # Retain only failure categories; never write provider addresses or keys to the report.
            errors = {}
            for line in log:
                message = line.rsplit(": ", 1)[-1].strip()
                if not message:
                    continue
                for secret in (str(v) for v in creds.values()):
                    message = message.replace(secret, "<redacted>")
                message = re.sub(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}", "<uuid>", message)
                message = re.sub(r"(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?", "<address>", message)
                errors[message] = errors.get(message, 0) + 1
    report = {"timestamp_utc": datetime.now(timezone.utc).isoformat(), "interface": IFACE,
              "subscriptions": "fresh" if args.refresh else "cached", "tries": args.tries,
              "workers": args.workers, "timeout": args.timeout,
              "error_categories": errors, "results": results}
    report_path = ROOT / "out/isp-test-results.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(f"Report: {report_path}")


if __name__ == "__main__":
    main()
