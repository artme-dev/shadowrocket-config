"""Build a local Shadowrocket ISP probe config; does not upload or activate it.

python3 build-isp-config.py             # isolated probe only
python3 build-isp-config.py --openai    # OpenAI through the ISP node
The ISP node is added once in Shadowrocket with Proxy Pass = OpenAI-Entry.
By default only speed.cloudflare.com is routed through it. --openai also changes
the OpenAI group; update the expected exit in the Mac guards before activation.
"""
import argparse
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent


def build(source: str, entry_regex: str, openai: bool = False) -> str:
    if not entry_regex or any(c in entry_regex for c in '\r\n,'):
        raise ValueError('Entry regex must be nonempty and contain no commas or newlines')
    re.compile(entry_regex)
    source = re.sub(r'^update-url\s*=.*$', '# Local ISP probe: remote auto-update disabled', source, flags=re.M)
    group = f'OpenAI-Entry = select, policy-regex-filter={entry_regex}'
    source = source.replace('[Proxy Group]', '[Proxy Group]\n' + group, 1)
    source = source.replace('[Rule]', '[Rule]\n# Isolated ISP probe; production OpenAI route stays unchanged.\nDOMAIN,speed.cloudflare.com,OpenAI-ISP-TEST', 1)
    if openai:
        source = re.sub(r'# OpenAI \(ChatGPT.*?(?=\n\[Rule\])',
                        '# OpenAI uses one ISP exit; its Proxy Pass is OpenAI-Entry.\n'
                        '# No DIRECT or VPN-only fallback: loss of the exit means loss of access.\n'
                        'OpenAI = fallback, policy-regex-filter=^OpenAI-ISP-TEST$, '
                        'url=https://chatgpt.com/cdn-cgi/trace, interval=300, timeout=5\n',
                        source, count=1, flags=re.S)
        source = source.replace('# Isolated ISP probe; production OpenAI route stays unchanged.',
                                '# ISP diagnostic endpoint follows the same exit as OpenAI.')
        if 'OpenAI = fallback, policy-regex-filter=^OpenAI-ISP-TEST$' not in source:
            raise ValueError('Could not replace the OpenAI group')
    if source.count(group) != 1 or 'DOMAIN,speed.cloudflare.com,OpenAI-ISP-TEST' not in source:
        raise ValueError('Expected Shadowrocket sections are missing or duplicated')
    return source


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--entry-regex', default='blanc Нью-Йорк|xeovo us-nyc-global4.*VLESS')
    parser.add_argument('--openai', action='store_true', help='route OpenAI through the ISP exit; update guard expectations before activating')
    args = parser.parse_args()
    source = (ROOT.parent / 'shadowrocket-config/artme.conf').read_text()
    output = ROOT / ('out/artme-isp-openai.conf' if args.openai else 'out/artme-isp-probe.conf')
    output.parent.mkdir(exist_ok=True)
    output.write_text(build(source, args.entry_regex, args.openai))
    print(output)
