"""Общие сетевые пробы: мимо туннеля, через изолированный sing-box и через живой маршрут.

Модуль ничего не меняет в системе. Сокеты и sing-box привязываются к физическому
интерфейсу, поэтому пробы видят серверы так же, как сам Shadowrocket, а не через него.
"""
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
import tempfile
import time

IP_BOUND_IF = getattr(socket, 'IP_BOUND_IF', 25)


def sh(args, timeout=15):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, '', 'timeout')
    except FileNotFoundError:
        return subprocess.CompletedProcess(args, 127, '', 'not found')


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


def physical_interface():
    text = sh(['/usr/sbin/scutil', '--nwi']).stdout.split('IPv6 network interface information')[0]
    for name, address in re.findall(r'^\s+(\w+) : flags.*\n\s+address\s+: (\S+)', text, flags=re.M):
        if not name.startswith(('utun', 'ipsec', 'ppp', 'lo')):
            return name, address
    return None, None


def vpn_interface():
    match = re.search(r'interface:\s*(utun\d+)\b', sh(['/sbin/route', '-n', 'get', 'default']).stdout)
    return match.group(1) if match else None


def xray_outbound(node, interface):
    """VLESS поверх XHTTP: sing-box этот транспорт не умеет, поэтому такой вход поднимает xray."""
    address = ipaddress.ip_address(node['server'])
    if not address.is_global or node['type'] != 'vless' or not node.get('tls') or node.get('skip-cert-verify'):
        raise ValueError('Unsupported or insecure entry configuration')
    name, fingerprint = node.get('servername', node['server']), node.get('client-fingerprint', 'chrome')
    options = node.get('xhttp-opts', {})
    stream = {'network': 'xhttp', 'xhttpSettings': {'path': options.get('path', '/'), 'mode': options.get('mode') or 'auto'},
              'sockopt': {'interface': interface}}
    if options.get('host'):
        stream['xhttpSettings']['host'] = options['host']
    if node.get('reality-opts'):
        reality = node['reality-opts']
        stream.update(security='reality', realitySettings={'serverName': name, 'publicKey': reality['public-key'],
                                                           'shortId': reality.get('short-id', ''), 'fingerprint': fingerprint})
    else:
        stream.update(security='tls', tlsSettings={'serverName': name, 'fingerprint': fingerprint})
    return {'type': 'xray', 'outbound': {'protocol': 'vless', 'streamSettings': stream, 'settings': {'vnext': [
        {'address': str(address), 'port': node['port'], 'users': [{'id': node['uuid'], 'encryption': 'none'}]}]}}}


def outbound(node, tag, interface):
    if node.get('network') == 'xhttp':
        return xray_outbound(node, interface)
    if node['type'] not in ('vless', 'hysteria2', 'ss', 'trojan') or node.get('skip-cert-verify') or (node['type'] == 'vless' and not node.get('tls')):
        raise ValueError('Unsupported or insecure entry configuration')
    if node.get('plugin') or (node['type']=='ss' and node.get('cipher') not in ('chacha20-ietf-poly1305','aes-128-gcm','aes-256-gcm')):
        raise ValueError('Only plain supported AEAD Shadowsocks is mapped')
    host = node['server']
    # Callers resolve names with resolve_outside first: the system resolver may be
    # Shadowrocket's fake-IP DNS, which a socket bound outside the tunnel must never use.
    address = ipaddress.ip_address(host)
    if not address.is_global:
        raise ValueError('Entry must resolve to a public address')
    tls = {'enabled': True, 'server_name': node.get('servername', node.get('sni', host)),
           'utls': {'enabled': True, 'fingerprint': node.get('client-fingerprint', 'chrome')}}
    if node['type'] == 'ss':
        return {'type':'shadowsocks','tag':tag,'server':str(address),'server_port':node['port'],
                'method':node['cipher'],'password':node['password'],'bind_interface':interface}
    if node['type'] == 'trojan':
        if node.get('network','tcp') != 'tcp':
            raise ValueError('Only Trojan TLS over TCP is mapped')
        return {'type':'trojan','tag':tag,'server':str(address),'server_port':node['port'],
                'password':node['password'],'tls':tls,'bind_interface':interface}
    if node['type'] == 'hysteria2':
        tls.pop('utls', None)
        return {'type': 'hysteria2', 'tag': tag, 'server': str(address), 'server_port': node['port'],
                'password': node['password'], 'tls': tls, 'bind_interface': interface}
    entry = {'type': 'vless', 'tag': tag, 'server': str(address), 'server_port': node['port'],
             'uuid': node['uuid'], 'tls': tls, 'bind_interface': interface}
    if node.get('alpn') == 'http/1.1':
        # WebSocket entries behind a CDN negotiate h2 otherwise and the upgrade fails.
        tls['alpn'] = ['http/1.1']
    if node.get('flow'):
        entry['flow'] = node['flow']
    if node.get('network') == 'ws':
        options = node['ws-opts']
        entry['transport'] = {'type': 'ws', 'path': options.get('path', '/'), 'headers': options.get('headers', {})}
    elif node.get('network', 'tcp') != 'tcp':
        raise ValueError('Unsupported VLESS transport')
    if node.get('reality-opts'):
        options = node['reality-opts']
        tls['reality'] = {'enabled': True, 'public_key': options['public-key'], 'short_id': options.get('short-id', '')}
    return entry


class Sidecar:
    """Изолированный sing-box: каждый вход и каждая цепочка на своём локальном SOCKS-порту.

    Входы с транспортом XHTTP поднимает соседний xray; sing-box ходит к нему по локальному
    SOCKS, поэтому цепочки через такие входы строятся так же, как через остальные.
    """

    def __init__(self, routes):
        self.routes, self.ports, self.processes, self.folder = routes, {}, [], None

    @staticmethod
    def _port(reserved):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        reserved.append(listener)
        return listener.getsockname()[1]

    @staticmethod
    def _save(path, value):
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            json.dump(value, stream)

    def __enter__(self):
        self.folder = tempfile.TemporaryDirectory()
        reserved, inbounds, outbounds, rules, helper = [], [], [], [], {'in': [], 'out': [], 'rules': [], 'ports': []}
        for tag, outbound in self.routes.items():
            self.ports[tag] = self._port(reserved)
            if outbound.get('type') == 'xray':
                port = self._port(reserved)
                helper['ports'].append(port)
                helper['in'].append({'tag': tag, 'listen': '127.0.0.1', 'port': port, 'protocol': 'socks', 'settings': {'udp': True}})
                helper['out'].append(dict(outbound['outbound'], tag=tag))
                helper['rules'].append({'type': 'field', 'inboundTag': [tag], 'outboundTag': tag})
                outbound = {'type': 'socks', 'version': '5', 'server': '127.0.0.1', 'server_port': port}
            inbounds.append({'type': 'socks', 'tag': 'in-' + tag, 'listen': '127.0.0.1', 'listen_port': self.ports[tag]})
            outbounds.append(dict(outbound, tag=tag))
            rules.append({'inbound': ['in-' + tag], 'action': 'route', 'outbound': tag})
        folder = Path(self.folder.name)
        self._save(folder / 'sidecar.json', {'log': {'level': 'error'}, 'inbounds': inbounds, 'outbounds': outbounds, 'route': {'rules': rules}})
        if helper['out']:
            self._save(folder / 'xray.json', {'log': {'loglevel': 'error'}, 'inbounds': helper['in'], 'outbounds': helper['out'],
                                              'routing': {'rules': helper['rules']}})
        for listener in reserved:
            listener.close()
        if sh(['sing-box', 'check', '-c', str(folder / 'sidecar.json')]).returncode:
            self.folder.cleanup()
            raise ValueError('sing-box отклонил проверочную конфигурацию')
        commands = [['sing-box', 'run', '-c', str(folder / 'sidecar.json')]]
        if helper['out']:
            commands.append(['xray', 'run', '-c', str(folder / 'xray.json')])
        for command in commands:
            self.processes.append(subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        deadline = time.monotonic() + 8
        for port in list(self.ports.values()) + helper['ports']:
            while True:
                if any(p.poll() is not None for p in self.processes) or time.monotonic() > deadline:
                    self.__exit__()
                    raise ValueError('sing-box или xray не подняли локальные порты')
                with socket.socket() as connection:
                    if connection.connect_ex(('127.0.0.1', port)) == 0:
                        break
                time.sleep(0.05)
        return self

    def __exit__(self, *_):
        for process in self.processes:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
        self.folder.cleanup()


def entry_route(node, interface, gateway=None):
    """Узел подписки → outbound sing-box с уже разрешённым адресом. None, если имя не существует."""
    address = resolve_outside(node['server'], interface, gateway)
    if not address:
        return None
    name = node.get('servername', node.get('sni', node['server']))
    return outbound(dict(node, server=address, servername=name), node['name'], interface), address, node['port'], name


def socks_route(exit_node, **placement):
    """ISP-выход как outbound sing-box; placement — detour=<вход> или bind_interface=<интерфейс>."""
    return dict({'type': 'socks', 'version': '5', 'server': exit_node['server'], 'server_port': exit_node['port'],
                 'username': exit_node['username'], 'password': exit_node['password']}, **placement)


def trace(port, host='www.cloudflare.com', connect=5, total=10):
    return curl('https://%s/cdn-cgi/trace' % host, socks=port, connect=connect, total=total)


def download(port, size, total=30):
    """Одна загрузка заданного размера через локальный SOCKS; скорость считается вместе с установкой соединения."""
    result = sh(['/usr/bin/curl', '--silent', '--noproxy', '', '--socks5-hostname', '127.0.0.1:%d' % port,
                 '--connect-timeout', '8', '--max-time', str(total), '--output', '/dev/null',
                 '--write-out', '%{http_code} %{size_download} %{time_total}',
                 'https://speed.cloudflare.com/__down?bytes=%d' % size], timeout=total + 4).stdout.split()
    good = len(result) == 3 and result[0] == '200' and result[1] == str(size)
    seconds = float(result[2]) if len(result) == 3 else 0.0
    return {'ok': good, 'seconds': seconds, 'mbps': round(size * 8 / 1e6 / seconds, 2) if good and seconds else None}


def udp_exit_ip(port, timeout=6):
    """IP, с которого UDP выходит через SOCKS5-порт: DNS-запрос myip.opendns.com через UDP-реле."""
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout) as control:
            control.settimeout(timeout)
            control.sendall(b'\x05\x01\x00')
            if control.recv(2) != b'\x05\x00':
                return None
            control.sendall(b'\x05\x03\x00\x01' + bytes(6))
            reply = control.recv(10)
            if len(reply) < 10 or reply[1] != 0:
                return None
            relay = ('127.0.0.1', struct.unpack('!H', reply[8:10])[0])
            host = 'myip.opendns.com'
            query = os.urandom(2) + b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'
            query += b''.join(bytes([len(p)]) + p.encode() for p in host.split('.')) + b'\x00\x00\x01\x00\x01'
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(timeout)
                udp.sendto(b'\x00\x00\x00\x01' + socket.inet_aton('208.67.222.222') + struct.pack('!H', 53) + query, relay)
                data = udp.recvfrom(2048)[0][10:]
            return socket.inet_ntoa(data[-4:]) if data[:2] == query[:2] and len(data) > 16 else None
    except (OSError, struct.error):
        return None


STAGES = {'dns': 'имя сервера больше не существует в DNS',
          'xray': 'для транспорта XHTTP нужен xray: brew install xray',
          'config': 'транспорт входа не поддержан проверкой',
          'tcp': 'сервер недоступен: TCP-соединение не устанавливается',
          'tls': 'TCP проходит, TLS-рукопожатие не завершается: блокировка по пути или сервер выключен',
          'tunnel': 'сервер отвечает, но туннель не поднимается: ключи или параметры узла устарели'}
CHAIN_TARGETS = ('www.cloudflare.com', 'chatgpt.com', 'api.anthropic.com')


def prepare_entries(nodes, interface, gateway=None):
    """Имя → (outbound, адрес, порт, SNI) для входов, которые можно проверить, и имя → этап отказа для остальных."""
    ready, failed = {}, {}
    for name, node in nodes.items():
        if node.get('network') == 'xhttp' and not shutil.which('xray'):
            failed[name] = 'xray'
            continue
        try:
            route = entry_route(dict(node, name=name), interface, gateway)
        except (ValueError, KeyError, OSError):
            failed[name] = 'config'
            continue
        if route is None:
            failed[name] = 'dns'
        else:
            ready[name] = route
    return ready, failed


def measure_entry(port, route, interface, rounds=2, total=10):
    """Несколько новых HTTPS-соединений через вход; для неработающего входа уточняет этап отказа."""
    _, address, server_port, name = route
    samples = [trace(port, total=total) for _ in range(rounds)]
    good = [s for s in samples if seen_ip(s)]
    record = {'rounds': rounds, 'passed': len(good), 'ips': sorted({seen_ip(s) for s in good}),
              'seconds': sorted(s['seconds'] for s in good)}
    if good:
        best = min(good, key=lambda s: s['seconds'])
        record.update(stage='ok', place=trace_place(best), best=best['seconds'])
    elif tcp_connect(address, server_port, interface) is None:
        record['stage'] = 'tcp'
    else:
        record['stage'] = 'tunnel' if tls_handshake(address, server_port, name, interface) else 'tls'
    return record


def measure_chain(port, expected, targets=CHAIN_TARGETS, connect=8, total=15):
    """Последовательные запросы через вход и ISP: каждый обязан показать закреплённый IP."""
    record = {'total': len(targets), 'passed': 0, 'seconds': [], 'wrong': None}
    for host in targets:
        response = trace(port, host, connect=connect, total=total)
        observed = seen_ip(response)
        if observed == expected:
            record['passed'] += 1
            record['seconds'].append(response['seconds'])
        elif observed:
            record['wrong'] = observed
    record['ok'] = record['passed'] == len(targets) and not record['wrong']
    return record
