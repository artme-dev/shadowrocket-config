# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml"]
# ///
"""Замер серверов для отбора пула: какие входы сейчас самые надёжные и быстрые с этой сети.

uv run tools/survey.py                    все пригодные серверы подписок, без обращений к ISP
uv run tools/survey.py --chain            плюс цепочка через ISP: текущие AI-входы и лучшие кандидаты (не больше 4)
uv run tools/survey.py --chain-entries blanc:Загреб blanc:Милан   цепочка через названные входы
uv run tools/survey.py --sources-dir DIR  готовый снимок подписок вместо загрузки

Ничего не меняет и не публикует. Результат — таблица и предложение состава в
out/survey/<время>/; решение о составе и правка profiles/ остаются за человеком.
Замеры идут мимо Shadowrocket, через sing-box на физическом интерфейсе.
"""
import argparse
import concurrent.futures
import datetime
import json
from pathlib import Path
import random
import re
import shutil
import statistics
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import sources
from probing import (Sidecar, curl, download, measure_chain, physical_interface, prepare_entries, seen_ip, sh, socks_route,
                     trace, trace_place, udp_exit_ip)

SCREEN_ROUNDS, FINAL_ROUNDS, FINALISTS = 3, 5, 12
CHAIN_LIMIT = 3      # у IPRoyal четыре адреса-источника; один запас оставляем живому устройству
MIN_MBPS = 5.0       # ниже этого на загрузке 5 МБ сервер считается слабым
KEEP_WITHIN = 1.5    # текущий сервер остаётся, пока он не медленнее лучшего в полтора раза
KEEP_SLACK = 0.3     # или не более чем на столько секунд: такую разницу человек не заметит
AUTO_URL = 'https://www.gstatic.com/generate_204'


def candidates_from(fetched):
    """Идентификатор → узел для всех серверов, которые можно положить в профиль и проверить."""
    usable, skipped = {}, {}
    for provider, nodes in fetched.items():
        for node in nodes:
            if provider == 'blanc':
                label = node['name'].split(',', 1)[0].split(' ', 1)[1]
                country = node['name'].split(',')[1].strip() if ',' in node['name'] else ''
            else:
                label, country = node['name'], re.sub(r'\s*\d*\s*[^\w\s].*$', '', node['name']).strip()
            key = '%s:%s' % (provider, label)
            if not sources.supported(node):
                skipped[key] = 'транспорт %s%s не поддержан сборщиком' % (node.get('network'), ' с mux' if node.get('mux') else '')
            elif label.startswith('Auto'):
                skipped[key] = 'локацию выбирает провайдер'
            else:
                usable[key] = dict(node, country=country, provider=provider, label=label)
    return usable, skipped


def current_pool():
    """Что стоит в профилях сейчас, в тех же идентификаторах."""
    settings = json.loads((ROOT / 'profiles/personal.json').read_text())
    key = {s['name']: '%s:%s' % (s['provider'], s['server']) for s in settings['servers']}
    subscriptions = json.loads((ROOT / 'profiles/subscriptions.json').read_text())
    return {'general': [key[name] for name in settings['rotation']['priority']],
            'isp': [key[name] for name in settings.get('isp_entries', [])],
            'pinned': [key[s['name']] for s in settings['servers'] if s.get('pinned')],
            'subscriptions': {name: profile['servers'] for name, profile in subscriptions.items()}}


def round_of_traces(keys, sidecar, data, seed):
    order = list(keys)
    random.Random(seed).shuffle(order)
    def one(key):
        response = trace(sidecar.ports[key])
        return key, {'ip': seen_ip(response), 'seconds': response['seconds'], 'place': trace_place(response)}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for key, sample in pool.map(one, order):
            data[key]['traces'].append(sample)


def grade(item):
    """Чем меньше, тем лучше: сначала надёжность, потом скорость."""
    good = [t for t in item['traces'] if t['ip']]
    failures = len(item['traces']) - len(good)
    median = statistics.median(t['seconds'] for t in good) if good else 99.0
    return failures, round(median, 3)


def summarize(key, item):
    good = [t for t in item['traces'] if t['ip']]
    row = {'key': key, 'provider': item['node']['provider'], 'label': item['node']['label'], 'country': item['node']['country'],
           'passed': len(good), 'total': len(item['traces']), 'ips': len({t['ip'] for t in good}),
           'median': round(statistics.median(t['seconds'] for t in good), 2) if good else None,
           'place': next((t['place'] for t in good), '')}
    for size in ('down1', 'down5'):
        if size in item:
            row[size] = item[size]['mbps'] if item[size]['ok'] else 0
    if 'auto' in item:
        row['auto'] = '%d/%d' % (sum(item['auto']), len(item['auto']))
    if 'chain' in item:
        chain = item['chain']
        row.update(chain_passed=chain['passed'], chain_total=chain['total'], chain_median=chain['median'],
                   chain_down=chain['down'], udp=chain['udp'])
    return row


def eligible_general(row):
    """Подробно замерен и нигде не оступился: все запросы, адрес AUTO и обе загрузки."""
    return (row['passed'] == row['total'] and row['total'] >= SCREEN_ROUNDS + FINAL_ROUNDS
            and row.get('auto', '').split('/')[0] == row.get('auto', '/x').split('/')[1]
            and row.get('down1', 0) > 0 and row.get('down5', 0) >= MIN_MBPS)


def propose(rows, pool, size):
    """Предложение состава. Оно основано на одном замере с одной сети; решает человек."""
    by_key = {r['key']: r for r in rows}
    ranked = sorted((r for r in rows if eligible_general(r)), key=lambda r: (r['median'], -r['down5']))
    best = ranked[0]['median'] if ranked else 0
    # Пул не перетряхиваем из-за сотых долей секунды: текущие серверы остаются, пока они
    # проходят все проверки и не заметно медленнее лучшего. Меняем только выбывших.
    limit = max(best * KEEP_WITHIN, best + KEEP_SLACK)
    general = [k for k in pool['general'] if k in by_key and eligible_general(by_key[k]) and by_key[k]['median'] <= limit]
    # Два входа с одним и тем же выходом — не резерв друг другу, поэтому выходы не повторяем.
    places = {by_key[k]['place'] for k in general}
    for row in ranked:
        if row['key'] not in general and row['place'] not in places and len(general) < size:
            general.append(row['key'])
            places.add(row['place'])
    chained = [r for r in rows if r.get('chain_total') and r['chain_passed'] == r['chain_total'] and r['udp'] and r['chain_down']]
    isp = [r['key'] for r in sorted(chained, key=lambda r: (r['ips'], r['chain_median']))[:2]]
    notes = []
    for key in pool['general']:
        row = by_key.get(key)
        if row is None:
            notes.append('%s: в подписке больше нет такого сервера%s' % (key, ' (закреплённый снимок)' if key in pool['pinned'] else ''))
        elif row['passed'] < row['total']:
            notes.append('%s: прошло %d из %d запросов' % (key, row['passed'], row['total']))
        elif not eligible_general(row):
            notes.append('%s: не прошёл загрузку или проверку адреса AUTO' % key)
    family = {}
    for name, servers in pool['subscriptions'].items():
        weak = [s for s in servers if s not in by_key or by_key[s]['passed'] < by_key[s]['total'] or by_key[s].get('down1') == 0]
        used = {by_key[s]['country'] for s in servers if s in by_key and s not in weak}
        swaps = {}
        for server in weak:
            country = by_key[server]['country'] if server in by_key else None
            options = [r for r in ranked if r['provider'] == 'blanc' and r['key'] not in servers and r['key'] not in swaps.values()
                       and (r['country'] == country or r['country'] not in used)]
            options.sort(key=lambda r: (r['country'] != country, r['median']))
            if options:
                swaps[server] = options[0]['key']
                used.add(options[0]['country'])
        if weak:
            family[name] = {'weak': weak, 'replace_with': swaps}
    return {'general': general, 'isp_entries': isp, 'notes': notes, 'subscriptions': family}


def table(rows, chain):
    head = ['Сервер', 'HTTPS', 'IP', 'Медиана, с', 'Выход', '1 МБ', '5 МБ', 'AUTO']
    if chain:
        head += ['Цепочка', 'Цепочка, с', 'Цепочка 1 МБ', 'UDP']
    lines = ['| ' + ' | '.join(head) + ' |', '|' + '---|' * len(head)]
    show = lambda value, form='%s': '—' if value in (None, '') else form % value
    for row in rows:
        cells = [row['key'], '%d/%d' % (row['passed'], row['total']), str(row['ips']), show(row['median'], '%.2f'), show(row['place']),
                 show(row.get('down1'), '%.1f'), show(row.get('down5'), '%.1f'), show(row.get('auto'))]
        if chain:
            cells += ['%d/%d' % (row['chain_passed'], row['chain_total']) if row.get('chain_total') else '—', show(row.get('chain_median'), '%.2f'),
                      show(row.get('chain_down'), '%.1f'), {True: 'да', False: 'нет'}.get(row.get('udp'), '—')]
        lines.append('| ' + ' | '.join(cells) + ' |')
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--chain', action='store_true', help='Проверить цепочку через ISP для текущих AI-входов и лучших кандидатов')
    parser.add_argument('--chain-entries', nargs='+', metavar='ID', help='Проверить цепочку через эти входы, например blanc:Загреб')
    parser.add_argument('--sources-dir', type=Path, help='Готовый снимок подписок вместо загрузки')
    parser.add_argument('--finalists', type=int, default=FINALISTS, help='Сколько лучших серверов замерять подробно')
    args = parser.parse_args()
    if not shutil.which('sing-box'):
        raise ValueError('Нужен sing-box: brew install sing-box')
    interface, _ = physical_interface()
    if not interface:
        raise ValueError('Нет активного сетевого интерфейса')
    gateway = (re.search(r'gateway:\s*(\S+)', sh(['/sbin/route', '-n', 'get', '-ifscope', interface, 'default']).stdout) or [None, None])[1]
    started = datetime.datetime.now().astimezone()
    run = ROOT / 'out/survey' / started.strftime('%Y-%m-%d-%H%M%S')
    secrets = json.loads((ROOT / 'profiles/secrets.local.json').read_text())
    providers = sorted(secrets['providers'])
    if args.sources_dir:
        shutil.copytree(args.sources_dir, run / 'sources')
        providers = [p for p in providers if (run / 'sources' / (p + '-source.json')).is_file()]
    else:
        sources.snapshot(run / 'sources', providers, secrets)
    fetched, _ = sources.load(run / 'sources', providers)
    usable, skipped = candidates_from(fetched)
    pool = current_pool()
    print('Замер %s, интерфейс %s. Кандидатов: %d, пропущено: %d.' % (started.strftime('%d.%m.%Y %H:%M'), interface, len(usable), len(skipped)))
    for reason in sorted(set(skipped.values())):
        print('  – пропущено %d: %s' % (sum(1 for r in skipped.values() if r == reason), reason))

    ready, failed = prepare_entries(usable, interface, gateway)
    data = {key: {'node': usable[key], 'traces': []} for key in ready}
    exit_key = json.loads((ROOT / 'profiles/personal.json').read_text())['routes']['OPENAI'].get('exit')
    exit_node = dict(secrets['exits'][exit_key]) if exit_key else None
    routes = {key: value[0] for key, value in ready.items()}
    if exit_node and (args.chain or args.chain_entries):
        for key in ready:
            routes['chain|' + key] = socks_route(exit_node, detour=key)

    with Sidecar(routes) as sidecar:
        for number in range(SCREEN_ROUNDS):
            round_of_traces(ready, sidecar, data, 40 + number)
            print('Отбор: круг %d из %d' % (number + 1, SCREEN_ROUNDS), flush=True)
        clean = sorted((k for k in data if grade(data[k])[0] == 0), key=lambda k: grade(data[k]))
        current = [k for k in pool['general'] + [s for servers in pool['subscriptions'].values() for s in servers] if k in data]
        finalists = list(dict.fromkeys(clean[:args.finalists] + current))
        for number in range(FINAL_ROUNDS):
            round_of_traces(finalists, sidecar, data, 60 + number)
        print('Финалисты (%d): ещё %d кругов' % (len(finalists), FINAL_ROUNDS), flush=True)
        for key in finalists:
            data[key]['down1'] = download(sidecar.ports[key], 1_000_000, total=20)
            data[key]['auto'] = [curl(AUTO_URL, socks=sidecar.ports[key], total=5)['http'] == 204 for _ in range(2)]
            data[key]['down5'] = download(sidecar.ports[key], 5_000_000, total=40)
        print('Загрузки и проверка адреса AUTO выполнены', flush=True)

        chain_keys = []
        if exit_node and (args.chain or args.chain_entries):
            if args.chain_entries:
                unknown = [k for k in args.chain_entries if k not in ready]
                if unknown:
                    raise ValueError('Нет таких проверяемых входов: %s' % ', '.join(unknown))
                chain_keys = args.chain_entries
            else:
                single = [k for k in sorted(finalists, key=lambda k: grade(data[k]))
                          if grade(data[k])[0] == 0 and len({t['ip'] for t in data[k]['traces']}) == 1 and data[k]['down1']['ok']]
                chain_keys = list(dict.fromkeys([k for k in pool['isp'] if k in ready] + single))
            chain_keys = chain_keys[:CHAIN_LIMIT]
            # Через ISP — строго по одному входу и не больше CHAIN_LIMIT: у IPRoyal лимит на адреса-источники.
            for key in chain_keys:
                port = sidecar.ports['chain|' + key]
                rounds = [measure_chain(port, exit_node['server']) for _ in range(2)]
                seconds = [s for r in rounds for s in r['seconds']]
                loaded = download(port, 1_000_000, total=30)
                data[key]['chain'] = {'passed': sum(r['passed'] for r in rounds), 'total': sum(r['total'] for r in rounds),
                                      'wrong': next((r['wrong'] for r in rounds if r['wrong']), None),
                                      'median': round(statistics.median(seconds), 2) if seconds else None,
                                      'down': loaded['mbps'] if loaded['ok'] else 0,
                                      'udp': udp_exit_ip(port) == exit_node['server']}
                print('Цепочка через %s: %d/%d' % (key, data[key]['chain']['passed'], data[key]['chain']['total']), flush=True)

    rows = sorted((summarize(key, item) for key, item in data.items()), key=lambda r: (r['total'] - r['passed'], -r['total'], r['median'] or 99))
    rows += [{'key': key, 'provider': usable[key]['provider'], 'label': usable[key]['label'], 'country': usable[key]['country'],
              'passed': 0, 'total': 0, 'ips': 0, 'median': None, 'place': 'нет в DNS' if stage == 'dns' else 'не поддержан'}
             for key, stage in failed.items()]
    proposal = propose(rows, pool, max(len(pool['general']), 5))
    proposal['current'] = pool
    proposal['chain_tested'] = chain_keys
    chain = bool(chain_keys)
    report = ['# Замер серверов %s' % started.strftime('%d.%m.%Y %H:%M %Z'), '',
              'Один Mac, интерфейс %s, мимо Shadowrocket. HTTPS — новые соединения до Cloudflare (%d кругов для всех, ещё %d для финалистов). '
              'IP — сколько разных адресов выхода увидел Cloudflare. Загрузки — Мбит/с вместе с установкой соединения; 0 — не завершилась. '
              'AUTO — ответы 204 от адреса, по которому Shadowrocket выбирает вход.' % (interface, SCREEN_ROUNDS, FINAL_ROUNDS), '',
              table(rows, chain), '', '## Пропущено', ''] + ['- %s: %s' % pair for pair in sorted(skipped.items())]
    sources.private_write(run / 'report.md', '\n'.join(report) + '\n')
    sources.private_write(run / 'proposal.json', json.dumps(proposal, ensure_ascii=False, indent=2) + '\n')
    sources.private_write(run / 'samples.json', json.dumps({k: {kk: vv for kk, vv in v.items() if kk != 'node'} for k, v in data.items()},
                                                           ensure_ascii=False, indent=1) + '\n')

    detailed = [r for r in rows if r['total'] > SCREEN_ROUNDS]
    print('\nФиналисты и текущие серверы')
    print(table(detailed, chain))
    print('\nПредложение (по одному замеру с этой сети)')
    print('  обычный VPN, по порядку AUTO: %s' % ', '.join(proposal['general']))
    print('  сейчас:                       %s' % ', '.join(pool['general']))
    if chain:
        print('  входы для AI (ISP-ENTRY):     %s' % (', '.join(proposal['isp_entries']) or 'ни один кандидат не прошёл цепочку целиком'))
        print('  сейчас:                       %s' % ', '.join(pool['isp']))
    else:
        print('  входы для AI не оценивались: нужен запуск с --chain')
    for note in proposal['notes']:
        print('  ! ' + note)
    for name, change in proposal['subscriptions'].items():
        print('  ! %s: слабые серверы %s; замена: %s' % (name, ', '.join(change['weak']),
                                                         ', '.join('%s → %s' % pair for pair in change['replace_with'].items()) or 'не найдена'))
    print('\nПолная таблица: %s' % (run / 'report.md').relative_to(ROOT))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, KeyError, FileNotFoundError) as exc:
        raise SystemExit('survey: %s' % exc) from None
