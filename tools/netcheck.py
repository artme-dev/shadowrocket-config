#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# dependencies = ["pyyaml"]
# ///
"""Проверка сетевой цепочки по звеньям и целиком. Только читает и пробует, ничего не меняет.

python3 tools/netcheck.py            вся лестница и вывод, какое звено сломано
python3 tools/netcheck.py live       что приложения видят сейчас через Shadowrocket
python3 tools/netcheck.py link       физическая сеть до VPN
python3 tools/netcheck.py entries    каждый VPN-вход отдельно, мимо Shadowrocket
python3 tools/netcheck.py chain      вход → ISP → сервис отдельно, мимо Shadowrocket
python3 tools/netcheck.py guards     watcher и kill switch на Mac
python3 tools/netcheck.py history    что и когда ломалось по журналу watcher

Работает без Claude и без uv: хватает системного python3 и curl; для entries и
chain нужен sing-box. VPN не трогает, профиль не меняет, приложения не закрывает.
Отчёт с IP, но без ключей, сохраняется в out/diagnostics/.
"""
import argparse
import concurrent.futures
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from probing import (STAGES, Sidecar, curl, dns_a, download, measure_chain, measure_entry, physical_interface, prepare_entries,
                     resolve_outside, seen_ip, sh, socks_route, vpn_interface)
SLOW_SECONDS = 6.0  # здоровая цепочка через ISP отвечает за 2.5–3.6 с
STATUS = Path.home() / 'Library/Caches/ai-watch/status.json'
WATCH_LOG = Path.home() / 'Library/Logs/ai-watch.jsonl'
LAYERS = ('link', 'live', 'entries', 'chain', 'guards')
TITLES = {'link': 'Физическая сеть (до VPN)', 'live': 'Сейчас через Shadowrocket',
          'entries': 'VPN-входы по отдельности (мимо Shadowrocket)',
          'chain': 'Цепочка вход → ISP → сервис (мимо Shadowrocket)',
          'fresh': 'Те же входы со свежими ключами из подписки',
          'guards': 'Защита на Mac'}
MARK = {True: '✓', False: '✗', None: '–', 'warn': '!'}


class Report:
    def __init__(self):
        self.rows, self.layer = [], None

    def add(self, layer, name, ok, detail='', seconds=None, **extra):
        if layer != self.layer:
            self.layer = layer
            print('\n' + TITLES[layer])
        row = {'layer': layer, 'name': name, 'ok': ok, 'detail': detail, **extra}
        if seconds is not None:
            row['seconds'] = round(seconds, 2)
            detail = (detail + ', ' if detail else '') + '%.2f с' % seconds
        self.rows.append(row)
        print('  %s %-34s %s' % (MARK[ok], name, detail), flush=True)
        return row

    def of(self, layer):
        return [r for r in self.rows if r['layer'] == layer]


# ---------- что проверяем ----------

def load_chain():
    """Входы и выходы последней сборки профиля плюс порядок из profiles/personal.json."""
    settings = json.loads((ROOT / 'profiles/personal.json').read_text())
    for candidate in ('out/published/artme-nodes.json', 'out/artme-nodes.json'):
        path = ROOT / candidate
        if path.is_file():
            nodes = json.loads(path.read_text())
            break
    else:
        raise ValueError('Нет out/artme-nodes.json: сначала собери профиль (uv run tools/build_personal.py)')
    entries = {n['name']: n for n in nodes if n['type'] != 'socks5'}
    exits = {n['name']: n for n in nodes if n['type'] == 'socks5'}
    isp_entries = [e for e in settings.get('isp_entries', settings['rotation']['priority']) if e in entries]
    expected = {route: exits['ISP-' + route]['server'] for route in ('OPENAI', 'CLAUDE') if 'ISP-' + route in exits}
    return {'settings': settings, 'entries': entries, 'exits': exits, 'isp_entries': isp_entries,
            'expected': expected, 'source': candidate, 'built': path.stat().st_mtime}


def check_link(report, context):
    interface, address = physical_interface()
    interface = context['forced_interface'] or interface
    context['interface'] = interface
    if not interface:
        report.add('link', 'Сетевой интерфейс', False, 'нет активного Wi-Fi или Ethernet с IPv4')
        return
    report.add('link', 'Сетевой интерфейс', True, '%s, адрес %s' % (interface, address))
    route = sh(['/sbin/route', '-n', 'get', '-ifscope', interface, 'default']).stdout
    gateway = (re.search(r'gateway:\s*(\S+)', route) or [None, None])[1]
    context['gateway'] = gateway
    if gateway:
        ping = sh(['/sbin/ping', '-c', '2', '-t', '3', '-b', interface, gateway], timeout=6)
        average = re.search(r'= [\d.]+/([\d.]+)/', ping.stdout)
        report.add('link', 'Роутер ' + gateway, ping.returncode == 0,
                   'отвечает, %s мс' % average.group(1) if average else 'не отвечает на ping')
    else:
        report.add('link', 'Роутер', False, 'нет шлюза по умолчанию на ' + interface)
    target = resolve_outside('ya.ru', interface, gateway)
    report.add('link', 'DNS мимо VPN', bool(target), 'ya.ru → %s' % target if target else 'имена не разрешаются')
    if target:
        response = curl('https://ya.ru/', interface=interface, resolve='ya.ru:443:' + target, total=8)
        report.add('link', 'Интернет напрямую', response['rc'] == 0 and response['http'] > 0,
                   'ya.ru отвечает (HTTP %d)' % response['http'] if response['http'] else 'нет ответа от ya.ru',
                   response['seconds'] if response['http'] else None)
    echo = resolve_outside('ifconfig.me', interface, gateway)
    if echo:
        home = seen_ip(curl('https://ifconfig.me/ip', interface=interface, resolve='ifconfig.me:443:' + echo, total=8))
        context['home_ip'] = home
        report.add('link', 'IP провайдера', True if home else None, home or 'не удалось узнать (не критично)')


def udp_through_chain(timeout=4):
    """Quad9 на порту 9953 идёт по узкому правилу профиля через OPENAI: проверка UDP для голоса."""
    started = time.monotonic()
    try:
        return bool(dns_a('chatgpt.com', '9.9.9.9', port=9953, timeout=timeout)), time.monotonic() - started
    except (OSError, IndexError, struct.error):
        return False, time.monotonic() - started


def check_live(report, context):
    tunnel = vpn_interface()
    context['tunnel'] = tunnel
    running = sh(['/usr/bin/pgrep', '-x', 'Shadowrocket']).returncode == 0
    report.add('live', 'Shadowrocket', running, 'запущен' if running else 'приложение не запущено')
    report.add('live', 'Туннель', bool(tunnel),
               'маршрут по умолчанию через ' + tunnel if tunnel else 'маршрут по умолчанию не через VPN')
    if not tunnel:
        return
    expected, home = context['chain']['expected'], context.get('home_ip')
    probes = [('OPENAI', 'chatgpt.com', 'https://chatgpt.com/cdn-cgi/trace'),
              ('OPENAI', 'api.openai.com', 'https://api.openai.com/cdn-cgi/trace'),
              ('CLAUDE', 'api.anthropic.com', 'https://api.anthropic.com/cdn-cgi/trace'),
              ('CLAUDE', 'claude.ai', 'https://claude.ai/cdn-cgi/trace'),
              ('OPENAI', 'правило OPENAI (api.ipify.org)', 'https://api.ipify.org'),
              ('CLAUDE', 'правило CLAUDE (icanhazip.com)', 'https://icanhazip.com'),
              ('OTHER', 'правило OTHER (checkip.amazonaws)', 'https://checkip.amazonaws.com'),
              ('DIRECT', 'правило DIRECT (ifconfig.me)', 'https://ifconfig.me/ip')]
    for route, name, url in probes:
        response = curl(url, interface=tunnel)
        observed = seen_ip(response)
        if observed is None:  # одна повторная попытка: единичный сбой не диагноз
            response = curl(url, interface=tunnel)
            observed = seen_ip(response)
        extra = {'route': route, 'observed': observed}
        if observed is None:
            reason = 'таймаут' if response['rc'] == 28 else 'HTTP %d' % response['http'] if response['http'] else 'нет соединения'
            report.add('live', name, False, reason, **extra)
            continue
        if route in expected:
            good = observed == expected[route]
            detail = observed + (' — закреплённый выход' if good else ' — НЕ закреплённый выход, ожидался ' + expected[route])
            report.add('live', name, good, detail, response['seconds'], wrong_exit=not good, **extra)
        elif route == 'OTHER':
            leaked = observed == home or observed in expected.values()
            detail = observed + (' — выход VPN' if not leaked else ' — это не VPN: совпал с провайдером или ISP')
            report.add('live', name, not leaked, detail, response['seconds'], **extra)
        else:
            good = home is None or observed == home
            report.add('live', name, good, observed + (' — провайдер' if good else ' — ожидался IP провайдера ' + home),
                       response['seconds'], **extra)
    good, seconds = udp_through_chain()
    report.add('live', 'UDP через цепочку (голос)', good, 'ответ получен' if good else 'нет ответа', seconds if good else None)


def entry_outbounds(report, layer, entries, context):
    """Конфигурация sing-box для входов, привязанных к физическому интерфейсу."""
    ready, failed = prepare_entries(entries, context['interface'], context.get('gateway'))
    for name, stage in failed.items():
        report.add(layer, name, False, STAGES[stage], entry=name, stage=stage)
    return ready


def probe_entries(report, layer, ready, sidecar, context):
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = dict(zip(ready, pool.map(lambda name: measure_entry(sidecar.ports[name], ready[name], context['interface']), ready)))
    for name, record in results.items():
        if record['stage'] == 'ok':
            detail = '%d/%d, выход %s %s' % (record['passed'], record['rounds'], record['ips'][0], record['place'])
            report.add(layer, name, True if record['passed'] == record['rounds'] else 'warn', detail, record['best'],
                       entry=name, passed=record['passed'])
        else:
            report.add(layer, name, False, STAGES[record['stage']], entry=name, passed=0, stage=record['stage'])


def probe_chain(report, entry, tag, sidecar, expected, label=None):
    record = measure_chain(sidecar.ports[tag], expected)
    name, slowest = label or '%s → ISP' % entry, max(record['seconds'] or [0.0])
    if record['wrong']:
        report.add('chain', name, False, 'ISP вернул другой IP: %s вместо %s' % (record['wrong'], expected), entry=entry, passed=record['passed'])
    elif record['ok']:
        slow = slowest > SLOW_SECONDS
        report.add('chain', name, 'warn' if slow else True,
                   '3/3 с закреплённым IP' + (', медленно' if slow else ''), slowest, entry=entry, passed=record['passed'], slow=slow)
    else:
        report.add('chain', name, False, '%d/%d запросов прошло' % (record['passed'], record['total']), entry=entry, passed=record['passed'])
    return record['ok']


def check_isolated(report, context, want_entries, want_chain, deep, exit_direct):
    chain = context['chain']
    if not shutil.which('sing-box'):
        report.add('entries', 'sing-box', None, 'не установлен: brew install sing-box; проверка мимо Shadowrocket пропущена')
        return
    if not context.get('interface'):
        context['interface'], _ = physical_interface()
        if not context['interface']:
            report.add('entries', 'Сетевой интерфейс', False, 'нет активного интерфейса для проб мимо VPN')
            return
    entries = chain['entries'] if want_entries else {name: chain['entries'][name] for name in chain['isp_entries']}
    ready = entry_outbounds(report, 'entries', entries, context)
    exit_node = next(iter(chain['exits'].values()), None)
    expected = exit_node['server'] if exit_node else None
    routes = {name: value[0] for name, value in ready.items()}
    if want_chain and exit_node:
        for name in chain['isp_entries']:
            if name in ready:
                routes['chain:' + name] = socks_route(exit_node, detour=name)
        if exit_direct:
            routes['chain:direct'] = socks_route(exit_node, bind_interface=context['interface'])
    if not routes:
        return
    with Sidecar(routes) as sidecar:
        if ready:
            probe_entries(report, 'entries', ready, sidecar, context)
        if not (want_chain and exit_node):
            return
        # Через ISP идём строго по одному входу: у IPRoyal лимит на число адресов-источников.
        primary_ok = None
        for index, name in enumerate(chain['isp_entries']):
            if 'chain:' + name not in routes:
                continue
            if index and primary_ok and not deep:
                report.add('chain', '%s → ISP' % name, None, 'резерв не проверялся: основной вход работает (--deep проверит)', entry=name)
                continue
            good = probe_chain(report, name, 'chain:' + name, sidecar, expected)
            primary_ok = good if primary_ok is None else primary_ok
        if exit_direct:
            probe_chain(report, None, 'chain:direct', sidecar, expected, label='ISP напрямую, без VPN')
        if deep and primary_ok:
            result = download(sidecar.ports['chain:' + chain['isp_entries'][0]], 1000000)
            report.add('chain', 'Загрузка 1 МБ через цепочку', result['ok'], 'получено полностью' if result['ok'] else 'оборвалась или таймаут',
                       result['seconds'] if result['ok'] else None)


def check_fresh(report, context):
    """Не работавшие входы из подписок — повтор со свежими ключами: отличает устаревший профиль от мёртвого сервера."""
    chain = context['chain']
    failed = [r['entry'] for r in report.of('entries') if r['ok'] is False and r.get('entry')]
    specs = [s for s in chain['settings']['servers'] if s['name'] in failed and not s.get('pinned')]
    if not specs or not context.get('interface'):
        return
    try:
        import sources
        secrets = json.loads((ROOT / 'profiles/secrets.local.json').read_text())
        fetched = {p: sources.fetch(p, secrets['providers'][p]) for p in sorted({s['provider'] for s in specs})}
        fresh = {s['name']: sources.choose(fetched[s['provider']], s) for s in specs}
    except ImportError:
        report.add('fresh', 'Свежая подписка', None, 'нет pyyaml: запусти «uv run tools/netcheck.py»')
        return
    except (ValueError, KeyError, OSError) as exc:
        report.add('fresh', 'Свежая подписка', None, 'не удалось получить: %s' % exc)
        return
    ready = entry_outbounds(report, 'fresh', fresh, context)
    if ready:
        with Sidecar({name: value[0] for name, value in ready.items()}) as sidecar:
            probe_entries(report, 'fresh', ready, sidecar, context)


def check_freshness(report, uid):
    """Снимок подписок стареет сам по себе: показываем возраст публикации и работает ли расписание."""
    scheduled = sh(['/bin/launchctl', 'print', 'gui/%s/com.local.custom-network-refresh' % uid]).returncode == 0
    published = None
    history = ROOT / 'out/refresh/history.jsonl'
    if history.is_file():
        for line in history.read_text().splitlines():
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if item.get('personal_published'):
                published = datetime.datetime.fromisoformat(item['at'])
    if published is None:
        report.add('guards', 'Возраст профиля', None, 'публикаций через refresh.py ещё не было')
    else:
        hours = (datetime.datetime.now().astimezone() - published).total_seconds() / 3600
        report.add('guards', 'Возраст профиля', True if hours < 36 else 'warn',
                   'опубликован %.0f ч назад%s' % (hours, '' if hours < 36 else ' — пора обновить: uv run tools/refresh.py --publish'))
    report.add('guards', 'Обновление по расписанию', True if scheduled else None,
               'расписание загружено' if scheduled else 'не включено: scheduled/enable.sh')


def check_guards(report, context):
    uid = str(os.getuid())
    agent = sh(['/bin/launchctl', 'print', 'gui/%s/com.local.ai-watch' % uid])
    script = re.search(r'(/\S+guard\.py)', agent.stdout)
    if agent.returncode:
        report.add('guards', 'Watcher (LaunchAgent)', False, 'не загружен: mac-guards/enable.sh')
    elif script and not Path(script.group(1)).is_file():
        report.add('guards', 'Watcher (LaunchAgent)', False, 'указывает на несуществующий ' + script.group(1))
    else:
        report.add('guards', 'Watcher (LaunchAgent)', True, 'загружен')
    try:
        status = json.loads(STATUS.read_text())
        age = (datetime.datetime.now().astimezone() - datetime.datetime.fromisoformat(status['at'])).total_seconds()
        states = ', '.join('%s %s' % (s['service'], s['status']) for s in status.get('services', [])) or status.get('status', '?')
        fresh = age < 240
        report.add('guards', 'Последняя проверка watcher', (status.get('status') == 'healthy') if fresh else 'warn',
                   '%s, %d с назад, режим %s%s' % (states, age, status.get('mode'), '' if fresh else ' — давно не обновлялась'),
                   watcher=status.get('status'))
    except (OSError, ValueError, KeyError):
        report.add('guards', 'Последняя проверка watcher', None, 'нет файла состояния')
    daemon = sh(['/bin/launchctl', 'print', 'system/com.local.artme-ai-guard'])
    report.add('guards', 'Kill switch (LaunchDaemon)', daemon.returncode == 0,
               'загружен; счётчики PF проверяет mac-guards/verify.sh (sudo)' if daemon.returncode == 0 else 'не загружен: mac-guards/enable.sh')
    check_freshness(report, uid)
    policy = ROOT / 'out/mac-guards/policy.json'
    if policy.is_file() and context['chain']['expected']:
        guarded = {k: v['expected_ip'] for k, v in json.loads(policy.read_text())['services'].items()}
        same = guarded == context['chain']['expected']
        report.add('guards', 'Ожидаемый IP у watcher', same,
                   'совпадает с профилем' if same else 'расходится с профилем: перегенерировать через mac-guards/enable.sh')


def show_history(hours):
    """Сводка журнала watcher: доля здоровых проверок по часам и связные периоды сбоев."""
    now = datetime.datetime.now().astimezone()
    since = now - datetime.timedelta(hours=hours)
    records = []
    for path in (WATCH_LOG.with_suffix('.previous.jsonl'), WATCH_LOG):
        if path.is_file():
            for line in path.read_text(errors='replace').splitlines():
                try:
                    item = json.loads(line)
                    at = datetime.datetime.fromisoformat(item['at'])
                except (ValueError, KeyError):
                    continue
                if at >= since and item.get('mode') in ('enforce', 'observe'):
                    records.append((at, item))
    records.sort(key=lambda pair: pair[0])
    print('Журнал watcher за %d ч: %d проверок' % (hours, len(records)))
    if not records:
        return 0

    def problems(item):
        if item.get('status') == 'vpn_unavailable':
            return {'VPN выключен'}
        return {'%s %s' % (s['service'], s['status']) for s in item.get('services', []) if s['status'] != 'healthy'}

    healthy = sum(1 for _, item in records if not problems(item))
    print('Здоровых: %d из %d (%.0f%%)' % (healthy, len(records), 100.0 * healthy / len(records)))
    wrong = [at for at, item in records if any('wrong_exit' in x for x in problems(item))]
    print('Подтверждённый неверный выход: %s' % (', '.join(at.strftime('%d.%m %H:%M') for at in wrong[:10]) if wrong else 'не было'))

    # Период сбоя: подряд идущие нездоровые проверки; до трёх здоровых подряд его не разрывают.
    episodes, current, calm, previous = [], None, 0, None
    for at, item in records:
        if current is not None and (at - previous).total_seconds() > 300:
            episodes.append(current)  # Mac спал: что было в паузе, неизвестно
            current = None
        previous = at
        bad = problems(item)
        if bad:
            if current is None:
                current = {'start': at, 'end': at, 'bad': 0, 'total': 0, 'kinds': {}}
            current['end'], calm = at, 0
            current['bad'] += 1
            for kind in bad:
                current['kinds'][kind] = current['kinds'].get(kind, 0) + 1
        elif current is not None:
            calm += 1
            if calm >= 3:
                episodes.append(current)
                current = None
        if current is not None:
            current['total'] += 1
    if current is not None:
        current['open'] = (now - current['end']).total_seconds() < 180
        episodes.append(current)
    gaps = [(a, b) for (a, _), (b, _) in zip(records, records[1:]) if (b - a).total_seconds() > 300]

    long_episodes = [e for e in episodes if (e['end'] - e['start']).total_seconds() >= 300]
    print('Периодов сбоев: %d, из них от 5 минут: %d' % (len(episodes), len(long_episodes)))
    for episode in long_episodes:
        minutes = (episode['end'] - episode['start']).total_seconds() / 60
        kinds = ', '.join('%s ×%d' % pair for pair in sorted(episode['kinds'].items(), key=lambda pair: -pair[1]))
        print('  %s – %s  %4.0f мин  %s%s' % (episode['start'].strftime('%d.%m %H:%M'), episode['end'].strftime('%H:%M'),
                                              minutes, kinds, '  (продолжается)' if episode.get('open') else ''))
    if gaps:
        total = sum((b - a).total_seconds() for a, b in gaps) / 3600
        print('Без проверок (Mac спал или watcher стоял): %d интервалов, всего %.1f ч' % (len(gaps), total))

    print('По часам (только часы со сбоями):')
    buckets = {}
    for at, item in records:
        bucket = buckets.setdefault(at.strftime('%d.%m %H:00'), [0, 0, at])
        bucket[0] += 1
        bucket[1] += 0 if problems(item) else 1
    troubled = [(key, value) for key, value in buckets.items() if value[1] < value[0]]
    for key, (count, good, _) in sorted(troubled, key=lambda pair: pair[1][2]):
        share = good / count
        print('  %s  %3.0f%% здоровых из %2d  %s' % (key, 100 * share, count, '█' * round(10 * (1 - share))))
    if not troubled:
        print('  сбоев не было')
    return 0


# ---------- вывод ----------

def verdict(report, context):
    """Самое раннее сломанное звено и что с ним делать."""
    lines, chain = [], context['chain']
    by = lambda layer: report.of(layer)
    failed = lambda layer: [r for r in by(layer) if r['ok'] is False]
    link = {r['name'].split(' ')[0]: r for r in by('link')}
    if failed('link'):
        first = failed('link')[0]['name']
        if first.startswith('Сетевой'):
            return ['Нет сети на самом Mac: Wi-Fi или кабель не подключены. VPN тут ни при чём.']
        if first.startswith('Роутер') and not link.get('Интернет', {}).get('ok'):
            return ['Mac не видит роутер: проблема в Wi-Fi или в самом роутере. VPN тут ни при чём.']
        if not link.get('Интернет', {}).get('ok'):
            return ['Роутер отвечает, но интернета за ним нет: проблема у провайдера или в DNS. VPN тут ни при чём.']
    live = by('live')
    entries = {r['entry']: r for r in by('entries') if r.get('entry')}
    chains = {r['entry']: r for r in by('chain') if r.get('entry')}
    fresh = {r['entry']: r for r in by('fresh') if r.get('entry')}
    primary = chain['isp_entries'][0] if chain['isp_entries'] else None
    dead = [n for n, r in entries.items() if r['ok'] is False]
    stale = [n for n in dead if fresh.get(n, {}).get('ok')]
    working_chain = [n for n in chain['isp_entries'] if chains.get(n, {}).get('ok') in (True, 'warn')]
    tunnel_down = any(r['name'] == 'Туннель' and r['ok'] is False for r in live)
    wrong = [r for r in live if r.get('wrong_exit')]
    ai_down = [r for r in live if r.get('route') in ('OPENAI', 'CLAUDE') and r['ok'] is False and not r.get('wrong_exit')]
    other_down = [r for r in live if r.get('route') == 'OTHER' and r['ok'] is False]

    if wrong:
        lines.append('ВНИМАНИЕ: %s видит не закреплённый IP (%s). Проверь в Shadowrocket: Global Routing = Config, '
                     'OPENAI = ISP-OPENAI, CLAUDE = ISP-CLAUDE.' % (', '.join(sorted({r['route'] for r in wrong})), wrong[0]['observed']))
    if tunnel_down:
        lines.append('Shadowrocket не подключён, поэтому OpenAI и Claude закрыты kill switch — так и задумано. Включи VPN в приложении.')
        if working_chain:
            lines.append('Сами входы и ISP в порядке (%s), после включения VPN всё должно заработать.' % ', '.join(working_chain))
    elif ai_down:
        services = ', '.join(sorted({r['route'] for r in ai_down}))
        if not chains:
            lines.append('%s не отвечает через Shadowrocket. Цепочка отдельно не проверялась: запусти полную проверку.' % services)
        elif primary in working_chain:
            lines.append('%s не отвечает через Shadowrocket, хотя та же цепочка %s → ISP отдельно работает. Дело в приложении или '
                         'профиле на устройстве: проверь ISP-ENTRY = %s и обнови Config по ссылке.' % (services, primary, primary))
        elif working_chain:
            lines.append('%s: основной вход %s не тянет цепочку, резерв %s работает. В Shadowrocket переключи ISP-ENTRY на %s.'
                         % (services, primary, working_chain[0], working_chain[0]))
        elif any(entries.get(n, {}).get('ok') for n in chain['isp_entries']):
            lines.append('%s: VPN-входы живы, но ISP-выход не отвечает ни через один из них. Проблема на стороне IPRoyal или его лимита '
                         'адресов. Запасного выхода нет намеренно; см. docs/incidents/2026-11-18-iproyal.md.' % services)
        else:
            lines.append('%s: не работает ни один вход для AI (%s).' % (services, ', '.join(chain['isp_entries'])))
    if other_down and not tunnel_down:
        alive = [n for n in chain['settings']['rotation']['priority'] if entries.get(n, {}).get('ok')]
        if alive:
            lines.append('Обычный трафик через VPN не идёт, хотя отдельно работают входы: %s. В Shadowrocket выбери в artem-personal '
                         'один из них вручную вместо AUTO.' % ', '.join(alive))
        elif entries:
            lines.append('Обычный трафик через VPN не идёт, и ни один вход отдельно не работает.')
    if stale:
        lines.append('Профиль устарел: %s не работает со старыми ключами, а со свежими из подписки работает. '
                     'Пересобери и опубликуй профиль, затем обнови Config.' % ', '.join(stale))
    rest = [n for n in dead if n not in stale]
    if rest:
        pinned = {s['name'] for s in chain['settings']['servers'] if s.get('pinned')}
        retried = [n for n in rest if n in fresh]
        text = 'Не работают входы: %s.' % ', '.join(rest)
        if retried:
            text += ' Свежие ключи из подписки не помогли: %s.' % ', '.join(retried)
        if pinned & set(rest):
            text += (' %s закреплены снимком в secrets.local.json и сами не обновляются: их параметры нужно взять из подписки '
                     'провайдера заново.' % ', '.join(n for n in rest if n in pinned))
        if not (ai_down or other_down or tunnel_down):
            text += ' Сейчас это не мешает: рабочие входы есть, но резерв меньше.'
        lines.append(text)
    slow = [r['name'] for r in report.rows if r.get('seconds', 0) > SLOW_SECONDS and r['layer'] in ('live', 'chain')]
    if slow and not ai_down:
        lines.append('Медленно (дольше %d с): %s. Соединение есть, но ISP или вход отвечают с задержкой.' % (SLOW_SECONDS, ', '.join(slow)))
    udp = [r for r in live if r['name'].startswith('UDP') and r['ok'] is False]
    if udp and not ai_down and not tunnel_down:
        lines.append('UDP через цепочку не проходит: голос в ChatGPT может не работать, остальное не затронуто.')
    guard_issues = [r['name'] for r in by('guards') if r['ok'] in (False, 'warn')]
    if guard_issues and not (tunnel_down or ai_down or wrong):
        lines.append('Защита Mac требует внимания: %s.' % ', '.join(guard_issues))
    if not lines:
        checked = [TITLES[l].split(' (')[0].lower() for l in LAYERS if by(l)]
        lines.append('Всё проверенное работает: %s.' % ', '.join(checked))
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('view', nargs='?', default='all', choices=['all', *LAYERS, 'history'])
    parser.add_argument('--deep', action='store_true', help='Проверить и резервные ISP-входы, добавить загрузку 1 МБ через цепочку')
    parser.add_argument('--exit-direct', action='store_true',
                        help='Дополнительно проверить ISP напрямую с физического интерфейса: ISP увидит домашний IP как ещё один источник')
    parser.add_argument('--interface', help='Физический интерфейс вместо автоопределения, например en0')
    parser.add_argument('--hours', type=int, default=24, help='Глубина журнала для history')
    args = parser.parse_args()
    if args.view == 'history':
        return show_history(args.hours)
    started = datetime.datetime.now().astimezone()
    context = {'chain': load_chain(), 'forced_interface': args.interface}
    report = Report()
    built = datetime.datetime.fromtimestamp(context['chain']['built']).strftime('%d.%m %H:%M')
    print('Проверка сети %s. Узлы: %s от %s.' % (started.strftime('%d.%m.%Y %H:%M'), context['chain']['source'], built))
    wanted = LAYERS if args.view == 'all' else (args.view,)
    if 'link' in wanted or args.view in ('live', 'entries', 'chain'):
        check_link(report, context)  # нужен и остальным: интерфейс, шлюз, IP провайдера
    if 'live' in wanted:
        check_live(report, context)
    if 'entries' in wanted or 'chain' in wanted:
        check_isolated(report, context, 'entries' in wanted, 'chain' in wanted, args.deep, args.exit_direct)
        check_fresh(report, context)
    if 'guards' in wanted:
        check_guards(report, context)
    conclusion = verdict(report, context)
    print('\nВывод')
    for line in conclusion:
        print('  ' + line)
    healthy = not any(r['ok'] is False for r in report.rows)
    folder = ROOT / 'out/diagnostics' / started.date().isoformat()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = folder / ('netcheck-%s.private.json' % started.strftime('%H%M%S'))
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, 'w') as stream:
        json.dump({'at': started.isoformat(), 'view': args.view, 'deep': args.deep, 'interface': context.get('interface'),
                   'tunnel': context.get('tunnel'), 'nodes': context['chain']['source'], 'healthy': healthy,
                   'rows': report.rows, 'verdict': conclusion}, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    print('\nОтчёт: %s' % path.relative_to(ROOT))
    return 0 if healthy else 2


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, KeyError, FileNotFoundError) as exc:
        raise SystemExit('netcheck: %s' % exc) from None
    except KeyboardInterrupt:
        raise SystemExit(130) from None
