# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml"]
# ///
"""Собирает персональные подписки Shadowrocket из подписки Xeovo и заливает их в секретные гисты.

Запуск: uv run build.py            — собрать и залить все профили
        uv run build.py --dry-run  — только собрать в out/, без заливки
"""
import argparse
import base64
import json
import subprocess
import sys
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).parent
GIST_FILE = "sub.yml"


def fetch(url_file: str, user_agent: str) -> list[dict]:
    url = (ROOT / url_file).read_text().strip()
    req = urllib.request.Request(url, headers={"User-Agent": user_agent})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return yaml.safe_load(resp.read())["proxies"]


def xeovo_servers() -> dict[str, list[dict]]:
    by_id: dict[str, list[dict]] = {}
    for p in fetch("source.url", "Shadowrocket"):
        # У каждого сервера два VLESS-варианта: старый (ws-path) и новый (ws-opts) — берём новый
        if (p["type"] == "vless" and "ws-opts" in p) or p["type"] == "hysteria2":
            # "🇫🇮 xeovo fi-global1 (VLESS (WS+TLS))" → "fi-global1"
            by_id.setdefault(p["name"].split(" xeovo ", 1)[1].split(" (", 1)[0], []).append(p)
    return by_id


def blanc_servers() -> dict[str, list[dict]]:
    # Clash-формат Blanc отдаёт только клиентам Clash, Shadowrocket получает vless://-ссылки
    by_id: dict[str, list[dict]] = {}
    for p in fetch("blanc.url", "clash.meta"):
        # "🇩🇪 Франкфурт-на-Майне, Германия, Extra" → "blanc:Франкфурт-на-Майне", имя → "🇩🇪 blanc Франкфурт-на-Майне"
        flag, city = p["name"].split(",", 1)[0].split(" ", 1)
        by_id.setdefault(f"blanc:{city}", []).append({**p, "name": f"{flag} blanc {city}"})
    return by_id


def build(by_id: dict[str, list[dict]], servers: list[str]) -> list[dict]:
    missing = [s for s in servers if s not in by_id]
    if missing:
        sys.exit(f"Нет в подписках: {', '.join(missing)}")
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
    parser = argparse.ArgumentParser()
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--profile', help='Build and publish only this subscription')
    args = parser.parse_args()
    dry_run = args.dry_run
    profiles_path = ROOT / "profiles.json"
    profiles = json.loads(profiles_path.read_text())
    if args.profile and args.profile not in profiles:
        parser.error('Unknown profile')
    selected_profiles = {args.profile: profiles[args.profile]} if args.profile else profiles
    wanted = [server for profile in selected_profiles.values() for server in profile['servers']]
    by_id = {}
    if any(not server.startswith('blanc:') for server in wanted):
        by_id.update(xeovo_servers())
    if any(server.startswith('blanc:') for server in wanted):
        by_id.update(blanc_servers())
    (ROOT / "out").mkdir(exist_ok=True)

    for name, profile in selected_profiles.items():
        selected = build(by_id, profile["servers"])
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
