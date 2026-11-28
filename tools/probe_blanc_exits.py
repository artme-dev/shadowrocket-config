# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml"]
# ///
"""Прогоняет серверы Blanc и показывает, откуда через каждый выходит обычный трафик и трафик OpenAI.

Blanc сам уводит OpenAI на отдельный выход, поэтому для OpenAI выбор сервера в Shadowrocket — не то же самое,
что страна выхода. Скрипт поднимает локальный sing-box (по SOCKS-порту на сервер) мимо правил Shadowrocket
и через каждый сервер спрашивает Cloudflare /cdn-cgi/trace.
К входам Blanc sing-box ходит напрямую через Wi-Fi (IFACE, по умолчанию en0), как сам Shadowrocket:
через туннель Shadowrocket входы рвут соединение (EOF). Другой интерфейс: IFACE=en1 uv run tools/probe_blanc_exits.py

Нужен sing-box: brew install sing-box
Запуск: uv run tools/probe_blanc_exits.py              — все серверы
        uv run tools/probe_blanc_exits.py Алматы Токио — только эти города
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from build_subscriptions import load_blanc

BASE_PORT = 20000
IFACE = os.environ.get("IFACE", "en0")
OPENAI_TRIES = 3


def outbound(p: dict, tag: str) -> dict:
    reality = p["reality-opts"]
    return {
        "type": "vless", "tag": tag, "server": p["server"], "server_port": p["port"], "uuid": p["uuid"],
        "bind_interface": IFACE,
        "flow": p["flow"], "packet_encoding": p["packet-encoding"],
        "tls": {
            "enabled": True, "server_name": p["servername"],
            "utls": {"enabled": True, "fingerprint": p["client-fingerprint"]},
            "reality": {"enabled": True, "public_key": reality["public-key"], "short_id": reality["short-id"]},
        },
    }


def singbox_config(proxies: list[dict]) -> dict:
    inbounds, outbounds, rules = [], [], []
    for i, p in enumerate(proxies):
        inbounds.append({"type": "socks", "tag": f"in{i}", "listen": "127.0.0.1", "listen_port": BASE_PORT + i})
        outbounds.append(outbound(p, f"out{i}"))
        rules.append({"inbound": [f"in{i}"], "outbound": f"out{i}"})
    return {"log": {"level": "error"}, "inbounds": inbounds, "outbounds": outbounds, "route": {"rules": rules}}


def trace(port: int, url: str) -> str:
    # --socks5-hostname: имя уходит на сервер как есть, как и из Shadowrocket — Blanc видит, что это OpenAI
    out = subprocess.run(
        ["curl", "-s", "-m", "15", "--socks5-hostname", f"127.0.0.1:{port}", url],
        capture_output=True, text=True,
    ).stdout
    fields = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    if "ip" not in fields:
        return "СБОЙ"
    return f"{fields['ip']} {fields.get('loc', '?')} {fields.get('colo', '?')}"


def probe(i: int, city: str) -> tuple[str, str, list[str]]:
    port = BASE_PORT + i
    return city, trace(port, "https://1.1.1.1/cdn-cgi/trace"), [
        trace(port, "https://chatgpt.com/cdn-cgi/trace") for _ in range(OPENAI_TRIES)
    ]


def wait_port(port: int, timeout: float = 10) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


def main() -> None:
    if not shutil.which("sing-box"):
        sys.exit("Нужен sing-box: brew install sing-box")
    by_id = load_blanc()
    wanted = sys.argv[1:]
    ids = [f"blanc:{c}" for c in wanted] if wanted else sorted(by_id)
    missing = [i for i in ids if i not in by_id]
    if missing:
        sys.exit(f"Нет в подписке Blanc: {', '.join(missing)}")
    proxies = [by_id[i][0] for i in ids]
    cities = [i.removeprefix("blanc:") for i in ids]

    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "config.json"
        config.write_text(json.dumps(singbox_config(proxies)))
        subprocess.run(["sing-box", "check", "-c", str(config)], check=True)
        proc = subprocess.Popen(["sing-box", "run", "-c", str(config)])
        try:
            if not wait_port(BASE_PORT + len(proxies) - 1):
                sys.exit("sing-box не поднялся")
            print(f"Проверяю {len(proxies)} серверов, это займёт минуту-две…\n")
            with ThreadPoolExecutor(max_workers=10) as pool:
                results = list(pool.map(lambda a: probe(*a), enumerate(cities)))
        finally:
            proc.terminate()

    print(f"{'Сервер':<20} {'Обычный трафик':<28} OpenAI ({OPENAI_TRIES} запроса)")
    for city, general, openai in results:
        ips = {o.split()[0] for o in openai if o != "СБОЙ"}
        mark = "✓ один IP" if len(ips) == 1 and "СБОЙ" not in openai else ""
        print(f"{city:<20} {general:<28} {' | '.join(openai)}  {mark}")


if __name__ == "__main__":
    main()
