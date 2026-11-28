# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml"]
# ///
"""Собирает подписки Shadowrocket «только серверы» и заливает их в секретные гисты.

uv run tools/build_subscriptions.py --dry-run               — собрать все подписки в out/subscriptions/
uv run tools/build_subscriptions.py --profile artem-public  — собрать и опубликовать одну
uv run tools/build_subscriptions.py                         — собрать и опубликовать все

Вход: profiles/subscriptions.json (какие серверы в какой подписке) и ссылка Blanc
из profiles/secrets.local.json. Результат содержит ключи и пишется только в игнорируемый out/.
"""
import argparse
import base64
import json
import subprocess
from pathlib import Path

from build_personal import private_write, provider_nodes

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ROOT / 'profiles/subscriptions.json'
GIST_FILE = 'sub.yml'


def blanc_servers(source: list[dict]) -> dict[str, list[dict]]:
    by_id: dict[str, list[dict]] = {}
    for p in source:
        # "🇩🇪 Франкфурт-на-Майне, Германия, Extra" → "blanc:Франкфурт-на-Майне", имя → "🇩🇪 blanc Франкфурт-на-Майне"
        flag, city = p['name'].split(',', 1)[0].split(' ', 1)
        by_id.setdefault(f'blanc:{city}', []).append({**p, 'name': f'{flag} blanc {city}'})
    return by_id


def load_blanc(sources_dir: Path | None = None) -> dict[str, list[dict]]:
    """Свежая подписка Blanc или её сохранённый снимок blanc-source.json."""
    if sources_dir:
        return blanc_servers(json.loads((sources_dir / 'blanc-source.json').read_text()))
    secrets = json.loads((ROOT / 'profiles/secrets.local.json').read_text())
    # Clash-формат Blanc отдаёт только клиентам Clash, Shadowrocket получает vless://-ссылки
    return blanc_servers(provider_nodes('blanc', secrets['providers']['blanc']))


def gh(*args: str, stdin: str | None = None) -> str:
    result = subprocess.run(['gh', *args], input=stdin, capture_output=True, text=True)
    if result.returncode:
        raise ValueError('GitHub operation failed; details hidden to avoid exposing private content')
    return result.stdout.strip()


def upload(name: str, profile: dict, path: Path, owner: str) -> str:
    if profile['gist']:
        gh('gist', 'edit', profile['gist'], '--filename', GIST_FILE, str(path))
    else:
        created = gh('gist', 'create', '--desc', f'sub {name}', '--filename', GIST_FILE, '-', stdin=path.read_text())
        profile['gist'] = created.rstrip('/').rsplit('/', 1)[1]
    return f"https://gist.githubusercontent.com/{owner}/{profile['gist']}/raw/{GIST_FILE}"


def main() -> None:
    import yaml
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--dry-run', action='store_true', help='Только собрать, без публикации')
    parser.add_argument('--profile', help='Собрать и опубликовать только эту подписку')
    parser.add_argument('--sources-dir', type=Path, help='Взять blanc-source.json из сохранённого снимка')
    args = parser.parse_args()
    profiles = json.loads(PROFILES.read_text())
    if args.profile and args.profile not in profiles:
        parser.error('Unknown profile')
    selected_profiles = {args.profile: profiles[args.profile]} if args.profile else profiles
    by_id = load_blanc(args.sources_dir)
    owner = None
    if not args.dry_run:
        # Гисты принадлежат тому же аккаунту, что и персональный профиль; чужой активный
        # аккаунт gh создал бы новый гист с ключами не там.
        owner = json.loads((ROOT / 'profiles/publish.local.json').read_text())['owner']
        if gh('api', 'user', '--jq', '.login') != owner:
            raise ValueError('Unexpected GitHub account')

    for name, profile in selected_profiles.items():
        missing = [s for s in profile['servers'] if s not in by_id]
        if missing:
            raise ValueError(f"Нет в подписках: {', '.join(missing)}")
        selected = [p for s in profile['servers'] for p in by_id[s]]
        path = ROOT / 'out/subscriptions' / f'{name}.yml'
        # Та же структура, что у подписок провайдеров: proxies + группа с ними
        group = {'name': profile.get('title', name), 'proxies': [p['name'] for p in selected], 'type': 'select'}
        private_write(path, yaml.safe_dump({'proxies': selected, 'proxy-groups': [group]}, allow_unicode=True, sort_keys=False))
        print(f'{name}: {len(selected)} серверов → {path.relative_to(ROOT)}')
        if not args.dry_run:
            url = upload(name, profile, path, owner)
            # sub:// — ссылка импорта Shadowrocket: base64 от URL подписки, после # — название
            print(f"  {url}\n  sub://{base64.b64encode(url.encode()).decode()}#{profile.get('title', name)}")

    if not args.dry_run:
        PROFILES.write_text(json.dumps(profiles, indent=2, ensure_ascii=False) + '\n')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, FileNotFoundError) as exc:
        raise SystemExit(f'Subscription build failed: {exc}') from None
