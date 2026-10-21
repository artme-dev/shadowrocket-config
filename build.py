# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml"]
# ///
"""Собирает персональные подписки Shadowrocket из подписки Xeovo и заливает их в секретные гисты.

Запуск: uv run build.py            — собрать и залить все профили
        uv run build.py --dry-run  — только собрать в out/, без заливки
"""
import base64
import json
import subprocess
import sys
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).parent
GIST_FILE = "sub.yml"


def fetch_source() -> list[dict]:
    url = (ROOT / "source.url").read_text().strip()
    req = urllib.request.Request(url, headers={"User-Agent": "Shadowrocket"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return yaml.safe_load(resp.read())["proxies"]


def server_id(proxy: dict) -> str:
    # "🇫🇮 xeovo fi-global1 (VLESS (WS+TLS))" → "fi-global1"
    return proxy["name"].split(" xeovo ", 1)[1].split(" (", 1)[0]


def is_wanted(proxy: dict) -> bool:
    # У каждого сервера два VLESS-варианта: старый (ws-path) и новый (ws-opts) — берём новый
    return (proxy["type"] == "vless" and "ws-opts" in proxy) or proxy["type"] == "hysteria2"


def build(proxies: list[dict], servers: list[str]) -> list[dict]:
    by_id: dict[str, list[dict]] = {}
    for p in proxies:
        if is_wanted(p):
            by_id.setdefault(server_id(p), []).append(p)
    missing = [s for s in servers if s not in by_id]
    if missing:
        sys.exit(f"Нет в подписке (VLESS ws-opts / Hysteria2): {', '.join(missing)}")
    return [p for s in servers for p in by_id[s]]


def upload(name: str, profile: dict, path: Path) -> str:
    if profile["gist"]:
        subprocess.run(["gh", "gist", "edit", profile["gist"], "--filename", GIST_FILE, str(path)], check=True)
    else:
        out = subprocess.run(
            ["gh", "gist", "create", "--desc", f"sub {name}", "--filename", GIST_FILE, "-"],
            input=path.read_text(), capture_output=True, text=True, check=True,
        ).stdout.strip()
        profile["gist"] = out.rstrip("/").rsplit("/", 1)[1]
    owner = subprocess.run(["gh", "api", "user", "--jq", ".login"], capture_output=True, text=True, check=True).stdout.strip()
    return f"https://gist.githubusercontent.com/{owner}/{profile['gist']}/raw/{GIST_FILE}"


def main() -> None:
    dry_run = "--dry-run" in sys.argv
    profiles_path = ROOT / "profiles.json"
    profiles = json.loads(profiles_path.read_text())
    proxies = fetch_source()
    (ROOT / "out").mkdir(exist_ok=True)

    for name, profile in profiles.items():
        selected = build(proxies, profile["servers"])
        path = ROOT / "out" / f"{name}.yml"
        # Та же структура, что у Xeovo: proxies + группа с ними
        group = {"name": profile.get("title", name), "proxies": [p["name"] for p in selected], "type": "select"}
        path.write_text(yaml.safe_dump({"proxies": selected, "proxy-groups": [group]}, allow_unicode=True, sort_keys=False))
        print(f"{name}: {len(selected)} серверов → {path}")
        if not dry_run:
            url = upload(name, profile, path)
            # sub:// — ссылка импорта Shadowrocket: base64 от URL подписки, после # — название
            print(f"  {url}\n  sub://{base64.b64encode(url.encode()).decode()}#{profile.get('title', name)}")

    if not dry_run:
        profiles_path.write_text(json.dumps(profiles, indent=2, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
