# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml"]
# ///
"""Техническое обновление профилей: свежие подписки → сборка → проверка → сравнение → публикация.

uv run tools/refresh.py                      собрать и проверить кандидата, показать отличия от опубликованного
uv run tools/refresh.py --publish            то же и опубликовать всё, что прошло проверку
uv run tools/refresh.py --only personal      только персональный профиль (или --only subscriptions)
uv run tools/refresh.py --sources-dir DIR    взять готовый снимок подписок вместо загрузки

Состав серверов и правила не меняются: берётся то, что записано в profiles/. Меняются
только ключи и адреса из подписок и список голосовых IP OpenAI. Кандидат публикуется,
только если основная AI-цепочка через него отдаёт закреплённый IP. Всё складывается в
out/refresh/<время>/, откуда сборку можно повторить.
"""
import argparse
import concurrent.futures
import datetime
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build_personal
import build_subscriptions
import sources
from probing import (STAGES, Sidecar, measure_chain, measure_entry, physical_interface, prepare_entries, sh, socks_route)

RUNS = ROOT / 'out/refresh'
KEEP_RUNS = 14
SUBSCRIPTION_SHARE = 0.7  # доля живых серверов, с которой подписку ещё стоит публиковать
MARK = {True: '✓', False: '✗', None: '–', 'warn': '!'}


def say(ok, text):
    print('  %s %s' % (MARK[ok], text), flush=True)


def ensure_account(owner):
    """Гисты принадлежат отдельному аккаунту; берём его токен, не трогая активный аккаунт gh."""
    if sh(['gh', 'api', 'user', '--jq', '.login']).stdout.strip() == owner:
        return
    token = sh(['gh', 'auth', 'token', '-u', owner]).stdout.strip()
    if not token:
        raise ValueError('gh не авторизован как %s: выполни gh auth login для этого аккаунта' % owner)
    os.environ['GH_TOKEN'] = token


def gist_file(gist, filename):
    result = sh(['gh', 'api', 'gists/%s' % gist], timeout=40)
    if result.returncode:
        return None
    stored = json.loads(result.stdout)['files'].get(filename)
    return stored['content'] if stored and not stored.get('truncated') else None


def published_text(local, gist, filename):
    """Что сейчас скачивают устройства: локальная запись публикации, иначе сам гист."""
    return local.read_text() if local.is_file() else gist_file(gist, filename)


# ---------- сравнение ----------

def profile_parts(body):
    proxies = dict(line.split(' = ', 1) for line in body.split('[Proxy]', 1)[1].split('[Proxy Group]', 1)[0].splitlines() if ' = ' in line)
    groups = [line for line in body.split('[Proxy Group]', 1)[1].split('[Rule]', 1)[0].splitlines() if line and not line.startswith('#')]
    rules = [line for line in body.split('[Rule]', 1)[1].splitlines() if line and not line.startswith('#')]
    voice = {line for line in rules if line.endswith(',OPENAI,no-resolve')}
    return proxies, groups, [line for line in rules if line not in voice], voice, body.split('[Proxy]', 1)[0]


def profile_diff(old, new):
    """Отличия двух профилей без ключей: только имена, группы и правила."""
    if old is None:
        return {'baseline': False}
    (op, og, orules, ov, ogen), (np_, ng, nrules, nv, ngen) = profile_parts(old), profile_parts(new)
    general = lambda text: [line for line in text.splitlines() if not line.startswith('#')]
    return {'baseline': True, 'identical': old == new,
            'entries_added': [n for n in np_ if n not in op], 'entries_removed': [n for n in op if n not in np_],
            'entries_rekeyed': [n for n in np_ if n in op and op[n] != np_[n]],
            'groups_changed': [g for g in ng if g not in og] if og != ng else [],
            'rules_added': [r for r in nrules if r not in orules], 'rules_removed': [r for r in orules if r not in nrules],
            'voice_added': len(nv - ov), 'voice_removed': len(ov - nv), 'general_changed': general(ogen) != general(ngen)}


def describe_profile_diff(diff):
    if not diff['baseline']:
        return ['нет записи об опубликованной версии: сравнить не с чем']
    if diff['identical']:
        return ['совпадает с опубликованным байт в байт']
    lines = []
    if diff['entries_added'] or diff['entries_removed']:
        lines.append('состав входов: +%s −%s' % (', '.join(diff['entries_added']) or '—', ', '.join(diff['entries_removed']) or '—'))
    if diff['entries_rekeyed']:
        lines.append('новые ключи или адреса: %s' % ', '.join(diff['entries_rekeyed']))
    if diff['groups_changed']:
        lines.append('изменены группы: %s' % '; '.join(g.split(' = ')[0] for g in diff['groups_changed']))
    if diff['rules_added'] or diff['rules_removed']:
        lines.append('правила: +%d −%d' % (len(diff['rules_added']), len(diff['rules_removed'])))
        lines += ['  + ' + r for r in diff['rules_added'][:8]] + ['  − ' + r for r in diff['rules_removed'][:8]]
    if diff['voice_added'] or diff['voice_removed']:
        lines.append('голосовые сети OpenAI: +%d −%d' % (diff['voice_added'], diff['voice_removed']))
    if diff['general_changed']:
        lines.append('изменён раздел [General]')
    return lines or ['отличия только в комментариях']


def subscription_diff(old_text, nodes):
    import yaml
    if old_text is None:
        return {'baseline': False}
    old = {p['name']: p for p in yaml.safe_load(old_text)['proxies']}
    new = {p['name']: p for p in nodes}
    return {'baseline': True, 'added': [n for n in new if n not in old], 'removed': [n for n in old if n not in new],
            'rekeyed': [n for n in new if n in old and old[n] != new[n]]}


def guard_drift(body, nodes):
    """Насколько установленная политика kill switch отстала от нового профиля."""
    policy_path = ROOT / 'out/mac-guards/policy.json'
    if not policy_path.is_file():
        return None
    policy = json.loads(policy_path.read_text())
    wanted = {'OPENAI': set(), 'CLAUDE': set(), 'DIRECT': set()}
    for line in body.split('[Rule]', 1)[1].splitlines():
        fields = line.strip().split(',')
        if len(fields) > 2 and fields[0] in ('IP-CIDR', 'IP-CIDR6') and fields[2] in wanted:
            wanted[fields[2]].add(str(ipaddress.ip_network(fields[1])))
    drift = {}
    for service in ('OPENAI', 'CLAUDE'):
        installed = set(policy['services'].get(service, {}).get('networks', []))
        if installed != wanted[service]:
            drift[service] = {'added': len(wanted[service] - installed), 'removed': len(installed - wanted[service])}
    exits = {n['server'] for n in nodes if n['type'] == 'socks5'}
    expected = {cfg['expected_ip'] for cfg in policy['services'].values()}
    if exits != expected:
        drift['exit'] = True
    return drift


# ---------- проверка кандидата ----------

def verify(personal, subscriptions, skip):
    """Пробы кандидата мимо Shadowrocket. Возвращает решение по каждому результату."""
    result = {'personal': None, 'subscriptions': {}}
    if skip:
        if personal:
            result['personal'] = {'gate': True, 'skipped': True}
        result['subscriptions'] = {name: {'gate': True, 'skipped': True} for name in subscriptions}
        return result
    if not shutil.which('sing-box'):
        raise ValueError('Нужен sing-box для проверки кандидата: brew install sing-box (или --skip-verify)')
    interface, _ = physical_interface()
    if not interface:
        raise ValueError('Нет активного сетевого интерфейса: проверить кандидата нечем')
    gateway = (re.search(r'gateway:\s*(\S+)', sh(['/sbin/route', '-n', 'get', '-ifscope', interface, 'default']).stdout) or [None, None])[1]
    entries, owners = {}, {}
    exit_node, isp_entries = None, []
    if personal:
        for node in personal['nodes']:
            if node['type'] == 'socks5':
                exit_node = exit_node or node
            else:
                entries['personal:' + node['name']] = node
        isp_entries = personal['settings'].get('isp_entries', personal['settings']['rotation']['priority'])
    for name, item in subscriptions.items():
        for node in item['nodes']:
            entries['%s:%s' % (name, node['name'])] = node
    ready, failed = prepare_entries(entries, interface, gateway)
    routes = {key: value[0] for key, value in ready.items()}
    for entry in isp_entries:
        if 'personal:' + entry in ready and exit_node:
            routes['chain:' + entry] = socks_route(exit_node, detour='personal:' + entry)
    records = {key: {'stage': stage, 'passed': 0} for key, stage in failed.items()}
    chains = {}
    if routes:
        with Sidecar(routes) as sidecar:
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                records.update(zip(ready, pool.map(lambda key: measure_entry(sidecar.ports[key], ready[key], interface), ready)))
            # Через ISP — по одному входу подряд: у IPRoyal лимит на число адресов-источников.
            for entry in isp_entries:
                if 'chain:' + entry in routes:
                    chains[entry] = measure_chain(sidecar.ports['chain:' + entry], exit_node['server'])
    if personal:
        print('\nПерсональный профиль: проверка кандидата')
        alive = []
        for node in personal['nodes']:
            if node['type'] == 'socks5':
                continue
            record = records['personal:' + node['name']]
            good = record['stage'] == 'ok'
            alive += [node['name']] if good else []
            say('warn' if good and record['passed'] < record['rounds'] else good,
                '%-24s %s' % (node['name'], '%d/%d, %.2f с, выход %s' % (record['passed'], record['rounds'], record['best'], record['place'])
                                    if good else STAGES[record['stage']]))
        for index, entry in enumerate(isp_entries):
            chain = chains.get(entry)
            if chain is None:
                say(False, '%-24s цепочку проверить не удалось: вход не работает' % (entry + ' → ISP'))
            elif chain['ok']:
                say(True, '%-24s %d/%d с закреплённым IP, до %.2f с' % (entry + ' → ISP', chain['passed'], chain['total'], max(chain['seconds'])))
            else:
                say(False if index == 0 else 'warn', '%-24s %d/%d%s' % (entry + ' → ISP', chain['passed'], chain['total'],
                                                                      ', ISP вернул другой IP' if chain['wrong'] else ''))
        primary = isp_entries[0] if isp_entries else None
        gate = bool(primary and chains.get(primary, {}).get('ok'))
        dead = [n['name'] for n in personal['nodes'] if n['type'] != 'socks5' and n['name'] not in alive]
        result['personal'] = {'gate': gate, 'alive': alive, 'dead': dead, 'chains': chains,
                              'reason': None if gate else 'основная AI-цепочка %s → ISP не подтвердила закреплённый IP' % primary}
    for name, item in subscriptions.items():
        print('\nПодписка %s: проверка кандидата' % name)
        alive, dead = [], []
        for node in item['nodes']:
            record = records['%s:%s' % (name, node['name'])]
            good = record['stage'] == 'ok'
            (alive if good else dead).append(node['name'])
            say(good, '%-32s %s' % (node['name'], '%d/%d, %.2f с' % (record['passed'], record['rounds'], record['best']) if good else STAGES[record['stage']]))
        need = math.ceil(SUBSCRIPTION_SHARE * len(item['nodes']))
        gate = len(alive) >= need
        result['subscriptions'][name] = {'gate': gate, 'alive': alive, 'dead': dead,
                                         'reason': None if gate else 'работает %d из %d серверов, нужно не меньше %d' % (len(alive), len(item['nodes']), need)}
    return result


def prune_runs():
    runs = sorted(p for p in RUNS.iterdir() if p.is_dir()) if RUNS.is_dir() else []
    for old in runs[:-KEEP_RUNS]:
        shutil.rmtree(old)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--publish', action='store_true', help='Опубликовать то, что прошло проверку')
    parser.add_argument('--only', choices=['personal', 'subscriptions'], help='Обновить только одно из двух')
    parser.add_argument('--sources-dir', type=Path, help='Готовый снимок подписок вместо загрузки')
    parser.add_argument('--skip-verify', action='store_true', help='Не проверять кандидата пробами (только для ручного разбора)')
    args = parser.parse_args()
    if args.skip_verify and args.publish:
        raise ValueError('Публикация без проверки запрещена: убери --skip-verify')
    started = datetime.datetime.now().astimezone()
    run = RUNS / started.strftime('%Y-%m-%d-%H%M%S')
    want_personal, want_subscriptions = args.only != 'subscriptions', args.only != 'personal'
    secrets = json.loads((ROOT / 'profiles/secrets.local.json').read_text())
    settings = json.loads((ROOT / 'profiles/personal.json').read_text())
    target = json.loads((ROOT / 'profiles/publish.local.json').read_text())
    print('Обновление профилей %s → %s' % (started.strftime('%d.%m.%Y %H:%M'), run.relative_to(ROOT)))

    print('\nИсточники')
    providers = sorted({s['provider'] for s in settings['servers'] if not s.get('pinned')} | {'blanc'})
    if args.sources_dir:
        shutil.copytree(args.sources_dir, run / 'sources')
        say(True, 'снимок из %s' % args.sources_dir)
    else:
        sources.snapshot(run / 'sources', providers, secrets)
        say(True, 'свежие подписки: %s; голосовые сети OpenAI' % ', '.join(providers))
    pinned = [s['name'] for s in settings['servers'] if s.get('pinned')]
    if pinned:
        say('warn', 'закреплённые узлы не обновляются из подписок: %s' % ', '.join(pinned))

    print('\nСборка')
    personal = subscriptions = None
    if want_personal:
        personal = build_personal.build(run / 'personal', run / 'sources')
        say(True, 'персональный профиль: %d входов, %d правил, проверка структуры пройдена'
            % (personal['validation']['entries'], personal['validation']['rules']))
    if want_subscriptions:
        subscriptions = build_subscriptions.build(run / 'subscriptions', run / 'sources')
        say(True, 'подписки: %s' % ', '.join('%s (%d)' % (name, len(item['nodes'])) for name, item in subscriptions.items()))

    checks = verify(personal, subscriptions or {}, args.skip_verify)

    print('\nОтличия от опубликованного')
    ensure_account(target['owner'])
    report = {'at': started.isoformat(), 'run': run.name, 'publish_requested': args.publish, 'personal': None, 'subscriptions': {}}
    if personal:
        old = published_text(ROOT / 'out/published/artme.conf', target['gist'], 'artme.conf')
        diff = profile_diff(old, personal['body'])
        for line in describe_profile_diff(diff):
            say(None, 'профиль: ' + line)
        drift = guard_drift(personal['body'], personal['nodes'])
        if drift:
            say('warn', 'kill switch на Mac отстал от профиля (%s): запусти mac-guards/enable.sh'
                % ', '.join('выходной IP' if key == 'exit' else '%s +%d −%d сетей' % (key, value['added'], value['removed'])
                            for key, value in drift.items()))
        report['personal'] = {**{k: v for k, v in checks['personal'].items() if k != 'chains'}, 'diff': diff, 'guard_drift': drift,
                              'sha256': personal['validation']['sha256'], 'published': False}
    profiles = json.loads(build_subscriptions.PROFILES.read_text())
    for name, item in (subscriptions or {}).items():
        gist = profiles[name]['gist']
        old = published_text(ROOT / 'out/published/subscriptions' / (name + '.yml'), gist, build_subscriptions.GIST_FILE) if gist else None
        diff = subscription_diff(old, item['nodes'])
        if not diff['baseline']:
            say(None, '%s: нет опубликованной версии' % name)
        else:
            say(None, '%s: +%d −%d серверов, новые ключи у %d' % (name, len(diff['added']), len(diff['removed']), len(diff['rekeyed'])))
        report['subscriptions'][name] = {**checks['subscriptions'][name], 'diff': diff, 'published': False}

    print('\nРешение')
    failed = False
    if personal:
        gate = checks['personal']['gate']
        failed |= not gate
        if not gate:
            say(False, 'профиль НЕ публикуется: ' + checks['personal']['reason'])
        elif args.publish:
            build_personal.publish(personal)
            for name in ('artme.conf', 'artme-nodes.json', 'semantic-validation.private.json'):
                shutil.copy2(run / 'personal' / name, ROOT / 'out' / name)  # текущая сборка для guards и netcheck
            report['personal']['published'] = True
            say(True, 'профиль опубликован и сверен с гистом побайтно')
        else:
            say(True, 'профиль прошёл проверку и готов к публикации (--publish)')
        if checks['personal'].get('dead'):
            say('warn', 'в профиле есть неработающие входы: %s' % ', '.join(checks['personal']['dead']))
    passing = {name: item for name, item in (subscriptions or {}).items() if checks['subscriptions'][name]['gate']}
    for name in (subscriptions or {}):
        if name not in passing:
            failed = True
            say(False, 'подписка %s НЕ публикуется: %s' % (name, checks['subscriptions'][name]['reason']))
        elif checks['subscriptions'][name].get('dead'):
            say('warn', '%s: не работают %s' % (name, ', '.join(checks['subscriptions'][name]['dead'])))
    if passing and args.publish:
        build_subscriptions.publish(passing)
        for name in passing:
            report['subscriptions'][name]['published'] = True
        say(True, 'подписки опубликованы и сверены: %s' % ', '.join(passing))
    elif passing:
        say(True, 'подписки прошли проверку и готовы к публикации: %s' % ', '.join(passing))
    if args.publish and (report['personal'] or {}).get('published') or any(s['published'] for s in report['subscriptions'].values()):
        print('\nНа устройствах: Shadowrocket → Config → обновить artme.conf; подписки → Update.')

    report['ok'] = not failed
    sources.private_write(run / 'report.json', json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    with (RUNS / 'history.jsonl').open('a') as stream:
        stream.write(json.dumps({'at': report['at'], 'run': run.name, 'ok': report['ok'],
                                 'personal_published': (report['personal'] or {}).get('published'),
                                 'subscriptions_published': [n for n, s in report['subscriptions'].items() if s['published']]},
                                ensure_ascii=False) + '\n')
    prune_runs()
    print('\nОтчёт: %s' % (run / 'report.json').relative_to(ROOT))
    return 0 if report['ok'] else 2


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, KeyError, FileNotFoundError) as exc:
        raise SystemExit('refresh: %s' % exc) from None
