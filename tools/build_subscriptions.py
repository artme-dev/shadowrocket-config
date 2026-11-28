# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml"]
# ///
"""Собирает подписки Shadowrocket «только серверы» и заливает их в секретные гисты.

uv run tools/build_subscriptions.py --dry-run               — собрать все подписки в out/subscriptions/
uv run tools/build_subscriptions.py --profile artem-public  — собрать и опубликовать одну
uv run tools/build_subscriptions.py                         — собрать и опубликовать все

Вход: profiles/subscriptions.json (какие серверы в какой подписке), ссылка Blanc из
profiles/secrets.local.json и ID гистов из profiles/publish.local.json. Результат содержит ключи и пишется только в игнорируемый out/.
"""
import argparse
import base64
import json
import subprocess
from pathlib import Path

import sources
from sources import private_write

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ROOT / 'profiles/subscriptions.json'
TARGET = ROOT / 'profiles/publish.local.json'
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
        return blanc_servers(json.loads((Path(sources_dir) / 'blanc-source.json').read_text()))
    secrets = json.loads((ROOT / 'profiles/secrets.local.json').read_text())
    return blanc_servers(sources.fetch('blanc', secrets['providers']['blanc']))


def build(output: Path, sources_dir: Path | None = None, only: str | None = None) -> dict[str, dict]:
    """Собрать подписки в output. Возвращает имя → {profile, nodes, path}."""
    import yaml
    profiles = json.loads(PROFILES.read_text())
    if only and only not in profiles:
        raise ValueError('Unknown profile')
    by_id = load_blanc(sources_dir)
    built = {}
    for name, profile in ({only: profiles[only]} if only else profiles).items():
        missing = [s for s in profile['servers'] if s not in by_id]
        if missing:
            raise ValueError(f"Нет в подписках: {', '.join(missing)}")
        selected = [p for s in profile['servers'] for p in by_id[s]]
        path = Path(output) / f'{name}.yml'
        # Та же структура, что у подписок провайдеров: proxies + группа с ними
        group = {'name': profile.get('title', name), 'proxies': [p['name'] for p in selected], 'type': 'select'}
        private_write(path, yaml.safe_dump({'proxies': selected, 'proxy-groups': [group]}, allow_unicode=True, sort_keys=False))
        built[name] = {'profile': profile, 'nodes': selected, 'path': path}
    return built


def gh(*args: str, stdin: str | None = None) -> str:
    result = subprocess.run(['gh', *args], input=stdin, capture_output=True, text=True)
    if result.returncode:
        raise ValueError('GitHub operation failed; details hidden to avoid exposing private content')
    return result.stdout.strip()


def publish(built: dict[str, dict]) -> dict[str, str]:
    """Залить собранные подписки в их гисты. Возвращает имя → raw-ссылка."""
    # Гисты принадлежат тому же аккаунту, что и персональный профиль; чужой активный
    # аккаунт gh создал бы новый гист с ключами не там.
    target = json.loads(TARGET.read_text())
    owner = target['owner']
    if gh('api', 'user', '--jq', '.login') != owner:
        raise ValueError('Unexpected GitHub account')
    gists = target.setdefault('subscriptions', {})
    urls = {}
    for name, item in built.items():
        gist = gists.get(name)
        if gist:
            gh('gist', 'edit', gist, '--filename', GIST_FILE, str(item['path']))
        else:
            created = gh('gist', 'create', '--desc', f'sub {name}', '--filename', GIST_FILE, '-', stdin=item['path'].read_text())
            gists[name] = gist = created.rstrip('/').rsplit('/', 1)[1]
            # ID секретного гиста — это и есть ссылка на подписку, поэтому он живёт вне Git.
            private_write(TARGET, json.dumps(target, indent=2, ensure_ascii=False) + '\n')
        stored = json.loads(gh('api', f'gists/{gist}'))['files'][GIST_FILE]
        if stored.get('truncated') or stored['content'] != item['path'].read_text():
            raise ValueError(f'Published subscription {name} could not be verified byte-for-byte')
        private_write(ROOT / 'out/published/subscriptions' / f'{name}.yml', item['path'].read_text())
        urls[name] = f'https://gist.githubusercontent.com/{owner}/{gist}/raw/{GIST_FILE}'
    return urls


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--dry-run', action='store_true', help='Только собрать, без публикации')
    parser.add_argument('--profile', help='Собрать и опубликовать только эту подписку')
    parser.add_argument('--sources-dir', type=Path, help='Взять blanc-source.json из сохранённого снимка')
    args = parser.parse_args()
    built = build(ROOT / 'out/subscriptions', args.sources_dir, args.profile)
    for name, item in built.items():
        print(f"{name}: {len(item['nodes'])} серверов → {item['path'].relative_to(ROOT)}")
    if not args.dry_run:
        for name, url in publish(built).items():
            title = built[name]['profile'].get('title', name)
            # sub:// — ссылка импорта Shadowrocket: base64 от URL подписки, после # — название
            print(f"{name}:\n  {url}\n  sub://{base64.b64encode(url.encode()).decode()}#{title}")


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, FileNotFoundError) as exc:
        raise SystemExit(f'Subscription build failed: {exc}') from None
