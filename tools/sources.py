"""Подписки провайдеров: загрузка, разбор в единый вид и снимки на диск.

Узел — словарь в стиле Clash (name, type, server, port, uuid, ...). Снимок — папка с
<провайдер>-source.json и chatgpt-voice.json: из него любую сборку можно повторить
без сети. Снимки содержат ключи и пишутся только в игнорируемый out/.
"""
import base64
from copy import deepcopy
import json
import os
import urllib.parse
import urllib.request

VOICE_URL = 'https://openai.com/chatgpt-voice.json'
# Blanc отдаёт Clash-формат только клиентам Clash; остальным достаются vless://-ссылки.
AGENTS = {'blanc': 'clash.meta'}


def private_write(path, text):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(descriptor, 0o600)
    with os.fdopen(descriptor, 'w') as stream:
        stream.write(text)


def parse_links(text):
    """Список vless://-ссылок (как у Durev) → узлы. Неподдержанные транспорты сохраняются с пометкой network."""
    nodes = []
    for line in text.splitlines():
        link = urllib.parse.urlsplit(line.strip())
        if link.scheme != 'vless' or not link.hostname:
            continue
        query = dict(urllib.parse.parse_qsl(link.query))
        node = {'type': 'vless', 'name': urllib.parse.unquote(link.fragment), 'server': link.hostname, 'port': link.port,
                'uuid': link.username, 'tls': query.get('security') in ('tls', 'reality'), 'udp': True,
                'network': query.get('type', 'tcp'), 'servername': query.get('sni', link.hostname)}
        if query.get('alpn'):
            node['alpn'] = query['alpn']
        if node['network'] == 'ws':
            node['ws-opts'] = {'path': query.get('path', '/'), 'headers': {'Host': query.get('host', link.hostname)}}
        elif node['network'] == 'xhttp':
            node['xhttp-opts'] = {'path': query.get('path', '/'), 'mode': query.get('mode')}
            if query.get('host'):
                node['xhttp-opts']['host'] = query['host']
        if query.get('security') == 'reality':
            node['reality-opts'] = {'public-key': query['pbk'], 'short-id': query.get('sid', '')}
        if query.get('fp'):
            node['client-fingerprint'] = query['fp']
        if query.get('mux'):
            node['mux'] = True
        nodes.append(node)
    return nodes


def fetch(provider, url):
    request = urllib.request.Request(url, headers={'User-Agent': AGENTS.get(provider, 'Shadowrocket')})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
    except Exception as exc:
        raise ValueError(f'Cannot fetch {provider} subscription ({type(exc).__name__}); private URL hidden') from None
    try:
        if provider == 'durev':
            nodes = parse_links(base64.b64decode(raw + b'==').decode())
        else:
            import yaml
            nodes = yaml.safe_load(raw)['proxies']
    except ImportError:
        raise
    except Exception as exc:
        raise ValueError(f'Unexpected {provider} subscription format ({type(exc).__name__})') from None
    if not nodes:
        raise ValueError(f'{provider} subscription is empty')
    return nodes


def fetch_voice():
    with urllib.request.urlopen(VOICE_URL, timeout=30) as response:
        return json.loads(response.read())


def supported(node):
    """Можно ли узел положить в профиль Shadowrocket и проверить через sing-box."""
    return node['type'] == 'vless' and node.get('network', 'tcp') in ('tcp', 'ws', 'xhttp') and not node.get('mux')


def choose(source, wanted):
    """Узел подписки, который соответствует записи servers из profiles/personal.json."""
    candidates = []
    for node in source:
        if node.get('type') != wanted['protocol']:
            continue
        if wanted['provider'] == 'blanc':
            matched = node['name'].split(',', 1)[0].endswith(' ' + wanted['server'])
        elif wanted['provider'] == 'durev':
            matched = node['name'] == wanted['server']
        else:
            matched = any(f" {label} {wanted['server']} (" in node['name'] for label in ('xeovo', 'xeo'))
            if node['type'] == 'vless':
                matched = matched and 'ws-opts' in node
        if matched:
            candidates.append(node)
    if not candidates:
        raise ValueError(f'No compatible source node for {wanted["name"]}')
    node = deepcopy(candidates[0])
    node['name'] = wanted['name']
    if any(node.get(key) for key in ('chain', 'dialer-proxy', 'underlying-proxy')):
        raise ValueError('An entry node already contains a chain')
    return node


def snapshot(folder, providers, secrets):
    """Скачать подписки перечисленных провайдеров и список голосовых IP в папку снимка."""
    for provider in providers:
        private_write(folder / f'{provider}-source.json',
                      json.dumps(fetch(provider, secrets['providers'][provider]), ensure_ascii=False, indent=1) + '\n')
    private_write(folder / 'chatgpt-voice.json', json.dumps(fetch_voice()) + '\n')
    return folder


def load(folder, providers):
    sources = {provider: json.loads((folder / f'{provider}-source.json').read_text()) for provider in providers}
    return sources, json.loads((folder / 'chatgpt-voice.json').read_text())
