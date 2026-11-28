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
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
IP_BOUND_IF = getattr(socket, 'IP_BOUND_IF', 25)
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


def sh(args, timeout=15):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, '', 'timeout')
    except FileNotFoundError:
        return subprocess.CompletedProcess(args, 127, '', 'not found')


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


# ---------- низкоуровневые пробы ----------

def bound_socket(kind, interface):
    sock = socket.socket(socket.AF_INET, kind)
    if interface:
        sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(interface))
    return sock


def dns_a(host, server, interface=None, port=53, timeout=3):
    """Один A-запрос по UDP; interface привязывает сокет мимо туннеля."""
    query = os.urandom(2) + b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'
    query += b''.join(bytes([len(part)]) + part.encode() for part in host.split('.')) + b'\x00\x00\x01\x00\x01'
    with bound_socket(socket.SOCK_DGRAM, interface) as sock:
        sock.settimeout(timeout)
        sock.sendto(query, (server, port))
        data = sock.recvfrom(2048)[0]
    if data[:2] != query[:2]:
        return []
    answers, position = struct.unpack('!H', data[6:8])[0], 12
    while data[position]:
        position += data[position] + 1
    position += 5
    found = []
    for _ in range(answers):
        if data[position] & 0xC0 == 0xC0:
            position += 2
        else:
            while data[position]:
                position += data[position] + 1
            position += 1
        kind, _, _, length = struct.unpack('!HHIH', data[position:position + 10])
        position += 10
        if kind == 1 and length == 4:
            found.append(socket.inet_ntoa(data[position:position + 4]))
        position += length
    return found


def resolve_outside(host, interface, gateway):
    """Публичный IPv4 мимо fake-IP DNS Shadowrocket: роутер, затем публичные резолверы."""
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        pass
    for server in [gateway, '77.88.8.8', '1.1.1.1', '8.8.8.8']:
        if not server:
            continue
        try:
            for address in dns_a(host, server, interface):
                if ipaddress.ip_address(address).is_global:
                    return address
        except (OSError, IndexError, struct.error):
            continue
    return None


def tcp_connect(address, port, interface, timeout=4):
    started = time.monotonic()
    try:
        with bound_socket(socket.SOCK_STREAM, interface) as sock:
            sock.settimeout(timeout)
            sock.connect((address, port))
        return time.monotonic() - started
    except OSError:
        return None


def tls_handshake(address, port, name, interface, timeout=6):
    """Завершается ли TLS-рукопожатие с сервером входа. Сертификат не оцениваем: важен сам ответ."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with bound_socket(socket.SOCK_STREAM, interface) as sock:
            sock.settimeout(timeout)
            sock.connect((address, port))
            with context.wrap_socket(sock, server_hostname=name):
                return True
    except (OSError, ssl.SSLError):
        return False


def curl(url, interface=None, socks=None, resolve=None, connect=5, total=12):
    """Новое HTTPS-соединение с проверкой TLS. Возвращает код, время и короткое тело."""
    command = ['/usr/bin/curl', '--silent', '--show-error', '--proto', '=https',
               '--connect-timeout', str(connect), '--max-time', str(total), '--max-filesize', '65536',
               '--write-out', '\n%{http_code} %{time_total}']
    # '*' отключает прокси из окружения; с явным SOCKS нужен пустой список исключений.
    command += ['--noproxy', '', '--socks5-hostname', '127.0.0.1:%d' % socks] if socks else ['--noproxy', '*']
    if interface:
        command += ['--interface', interface]
    if resolve:
        command += ['--resolve', resolve]
    result = sh(command + [url], timeout=total + 3)
    body, _, tail = result.stdout.rpartition('\n')
    parts = tail.split()
    http = int(parts[0]) if len(parts) == 2 and parts[0].isdigit() else 0
    return {'rc': result.returncode, 'http': http, 'seconds': float(parts[1]) if len(parts) == 2 else 0.0, 'body': body}


def seen_ip(response):
    """IP из /cdn-cgi/trace или из тела сервиса «покажи мой IP»."""
    if response['rc'] or response['http'] != 200:
        return None
    fields = dict(line.split('=', 1) for line in response['body'].splitlines() if '=' in line)
    candidate = fields.get('ip', response['body'].strip())
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def trace_place(response):
    fields = dict(line.split('=', 1) for line in response['body'].splitlines() if '=' in line)
    return ' '.join(x for x in (fields.get('loc'), fields.get('colo')) if x)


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


def physical_interface():
    text = sh(['/usr/sbin/scutil', '--nwi']).stdout.split('IPv6 network interface information')[0]
    for name, address in re.findall(r'^\s+(\w+) : flags.*\n\s+address\s+: (\S+)', text, flags=re.M):
        if not name.startswith(('utun', 'ipsec', 'ppp', 'lo')):
            return name, address
    return None, None


def vpn_interface():
    match = re.search(r'interface:\s*(utun\d+)\b', sh(['/sbin/route', '-n', 'get', 'default']).stdout)
    return match.group(1) if match else None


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


class Sidecar:
    """Изолированный sing-box: каждый вход и каждая цепочка на своём локальном SOCKS-порту."""

    def __init__(self, routes):
        self.routes, self.ports, self.process, self.folder = routes, {}, None, None

    def __enter__(self):
        self.folder = tempfile.TemporaryDirectory()
        reserved, inbounds, outbounds, rules = [], [], [], []
        for tag, outbound in self.routes.items():
            listener = socket.socket()
            listener.bind(('127.0.0.1', 0))
            reserved.append(listener)
            self.ports[tag] = listener.getsockname()[1]
            inbounds.append({'type': 'socks', 'tag': 'in-' + tag, 'listen': '127.0.0.1', 'listen_port': self.ports[tag]})
            outbounds.append(dict(outbound, tag=tag))
            rules.append({'inbound': ['in-' + tag], 'action': 'route', 'outbound': tag})
        config = Path(self.folder.name) / 'sidecar.json'
        descriptor = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            json.dump({'log': {'level': 'error'}, 'inbounds': inbounds, 'outbounds': outbounds, 'route': {'rules': rules}}, stream)
        for listener in reserved:
            listener.close()
        if sh(['sing-box', 'check', '-c', str(config)]).returncode:
            self.folder.cleanup()
            raise ValueError('sing-box отклонил проверочную конфигурацию')
        self.process = subprocess.Popen(['sing-box', 'run', '-c', str(config)],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 6
        for port in self.ports.values():
            while True:
                if self.process.poll() is not None or time.monotonic() > deadline:
                    self.__exit__()
                    raise ValueError('sing-box не поднял локальные порты')
                with socket.socket() as connection:
                    if connection.connect_ex(('127.0.0.1', port)) == 0:
                        break
                time.sleep(0.05)
        return self

    def __exit__(self, *_):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.folder.cleanup()


def entry_outbounds(report, layer, entries, context):
    """Конфигурация sing-box для входов, привязанных к физическому интерфейсу."""
    from benchmark_entries import outbound
    ready = {}
    for name, node in entries.items():
        address = resolve_outside(node['server'], context['interface'], context.get('gateway'))
        if not address:
            report.add(layer, name, False, 'имя сервера больше не существует в DNS', entry=name, stage='dns')
            continue
        pinned = dict(node, server=address, servername=node.get('servername', node.get('sni', node['server'])))
        try:
            ready[name] = (outbound(pinned, name, context['interface']), address, node['port'], pinned['servername'])
        except (ValueError, KeyError, OSError):
            report.add(layer, name, False, 'протокол входа не поддержан проверкой', entry=name, stage='config')
    return ready


def probe_entries(report, layer, ready, sidecar, context):
    def one(name):
        _, address, port, sni = ready[name]
        samples = [curl('https://www.cloudflare.com/cdn-cgi/trace', socks=sidecar.ports[name], total=10) for _ in range(2)]
        tcp = tcp_connect(address, port, context['interface'])
        # Этап отказа уточняем только для неработающего входа, чтобы не делать лишних соединений.
        tls = tls_handshake(address, port, sni, context['interface']) if tcp is not None and not any(map(seen_ip, samples)) else None
        return name, (tcp, tls), samples
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = {name: (tcp, samples) for name, tcp, samples in pool.map(one, ready)}
    for name in ready:
        (tcp, tls), samples = results[name]
        good = [s for s in samples if seen_ip(s)]
        if good:
            best = min(good, key=lambda s: s['seconds'])
            detail = '%d/2, выход %s %s' % (len(good), seen_ip(best), trace_place(best))
            report.add(layer, name, True if len(good) == 2 else 'warn', detail, best['seconds'], entry=name, passed=len(good))
        else:
            if tcp is None:
                stage, detail = 'tcp', 'сервер недоступен: TCP-соединение не устанавливается'
            elif tls is False:
                stage, detail = 'tls', 'TCP проходит, TLS-рукопожатие не завершается: блокировка по пути или сервер выключен'
            else:
                stage, detail = 'tunnel', 'сервер отвечает, но туннель не поднимается: ключи или параметры узла устарели'
            report.add(layer, name, False, detail, entry=name, passed=0, stage=stage)


def probe_chain(report, entry, tag, sidecar, expected, label=None):
    """Три последовательных запроса через вход и ISP; каждый обязан показать закреплённый IP."""
    passed, slowest, wrong = 0, 0.0, None
    targets = ('www.cloudflare.com', 'chatgpt.com', 'api.anthropic.com')
    for host in targets:
        response = curl('https://%s/cdn-cgi/trace' % host, socks=sidecar.ports[tag], connect=8, total=15)
        observed = seen_ip(response)
        if observed == expected:
            passed += 1
            slowest = max(slowest, response['seconds'])
        elif observed:
            wrong = observed
    name = label or '%s → ISP' % entry
    if wrong:
        report.add('chain', name, False, 'ISP вернул другой IP: %s вместо %s' % (wrong, expected), entry=entry, passed=passed)
    elif passed == len(targets):
        slow = slowest > SLOW_SECONDS
        report.add('chain', name, 'warn' if slow else True,
                   '3/3 с закреплённым IP' + (', медленно' if slow else ''), slowest, entry=entry, passed=passed, slow=slow)
    else:
        report.add('chain', name, False, '%d/3 запросов прошло' % passed, entry=entry, passed=passed)
    return passed == len(targets)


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
        socks = {'type': 'socks', 'version': '5', 'server': exit_node['server'], 'server_port': exit_node['port'],
                 'username': exit_node['username'], 'password': exit_node['password']}
        for name in chain['isp_entries']:
            if name in ready:
                routes['chain:' + name] = dict(socks, detour=name)
        if exit_direct:
            routes['chain:direct'] = dict(socks, bind_interface=context['interface'])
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
            tag = 'chain:' + chain['isp_entries'][0]
            response = sh(['/usr/bin/curl', '--silent', '--noproxy', '', '--socks5-hostname', '127.0.0.1:%d' % sidecar.ports[tag],
                           '--connect-timeout', '8', '--max-time', '30', '--output', '/dev/null',
                           '--write-out', '%{http_code} %{size_download} %{time_total}',
                           'https://speed.cloudflare.com/__down?bytes=1000000'], timeout=34).stdout.split()
            good = len(response) == 3 and response[0] == '200' and response[1] == '1000000'
            report.add('chain', 'Загрузка 1 МБ через цепочку', good, 'получено полностью' if good else 'оборвалась или таймаут',
                       float(response[2]) if good else None)


def check_fresh(report, context):
    """Не работавшие входы из подписок — повтор со свежими ключами: отличает устаревший профиль от мёртвого сервера."""
    chain = context['chain']
    failed = [r['entry'] for r in report.of('entries') if r['ok'] is False and r.get('entry')]
    specs = [s for s in chain['settings']['servers'] if s['name'] in failed and not s.get('pinned')]
    if not specs or not context.get('interface'):
        return
    try:
        from build_personal import choose, provider_nodes
        secrets = json.loads((ROOT / 'profiles/secrets.local.json').read_text())
        sources = {p: provider_nodes(p, secrets['providers'][p]) for p in sorted({s['provider'] for s in specs})}
        fresh = {s['name']: choose(sources[s['provider']], s) for s in specs}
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
