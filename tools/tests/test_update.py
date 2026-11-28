"""Разбор подписок, сравнение профилей и предложение состава. Сеть не используется."""
import base64
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sources

if sys.version_info >= (3, 11):
    import refresh
    import survey

PROFILE = '''# header
[General]
update-url = https://example.invalid/artme.conf

[Proxy]
VPN-A = vless, 192.0.2.1, 443, password=%s
VPN-B = vless, 192.0.2.2, 443, password=bbb
ISP-OPENAI = socks5, 203.0.113.7, 1080, user, pass

[Proxy Group]
AUTO = fallback, VPN-A, VPN-B
OPENAI = select, ISP-OPENAI, REJECT

[Rule]
IP-CIDR,198.51.100.0/24,OPENAI,no-resolve
DOMAIN-SUFFIX,openai.com,OPENAI
FINAL,OTHER
'''


class SourcesTests(unittest.TestCase):
    def test_links_are_parsed_per_transport(self):
        text = ('vless://uuid-1@ws.example.com:443?type=ws&security=tls&sni=ws.example.com&host=ws.example.com&path=%2Fp&alpn=http%2F1.1&fp=chrome#France%20%F0%9F%87%AB%F0%9F%87%B7\n'
                'vless://uuid-2@203.0.113.9:8443?type=xhttp&security=reality&sni=cdn.example&pbk=KEY&sid=ab&path=%2Fx&mode=auto#USA\n'
                'vless://uuid-3@mux.example.com:443?type=ws&security=tls&sni=mux.example.com&host=mux.example.com&path=%2F&mux=1#Finland 52\n')
        ws, xhttp, mux = sources.parse_links(text)
        self.assertEqual((ws['name'], ws['network'], ws['ws-opts']['path'], ws['alpn']), ('France 🇫🇷', 'ws', '/p', 'http/1.1'))
        self.assertTrue(sources.supported(ws))
        self.assertEqual(xhttp['reality-opts'], {'public-key': 'KEY', 'short-id': 'ab'})
        self.assertEqual(xhttp['xhttp-opts'], {'path': '/x', 'mode': 'auto'})
        self.assertTrue(sources.supported(xhttp))
        self.assertFalse(sources.supported(mux))

    def test_choose_matches_each_provider_by_its_own_label(self):
        blanc = [{'name': '🇭🇷 Загреб, Хорватия, Extra', 'type': 'vless'}, {'name': '🇫🇷 Париж, Франция, Extra', 'type': 'vless'}]
        durev = [{'name': 'France 🇫🇷', 'type': 'vless'}, {'name': 'France 🇫🇷 → [x]', 'type': 'vless'}]
        self.assertEqual(sources.choose(blanc, {'name': 'VPN-P', 'provider': 'blanc', 'server': 'Париж', 'protocol': 'vless'})['name'], 'VPN-P')
        chosen = sources.choose(durev, {'name': 'VPN-D', 'provider': 'durev', 'server': 'France 🇫🇷', 'protocol': 'vless'})
        self.assertEqual(chosen['name'], 'VPN-D')
        self.assertEqual(durev[0]['name'], 'France 🇫🇷')  # источник не изменён
        with self.assertRaises(ValueError):
            sources.choose(blanc, {'name': 'VPN-X', 'provider': 'blanc', 'server': 'Милан', 'protocol': 'vless'})

    def test_durev_payload_is_base64_of_links(self):
        payload = base64.b64encode(b'vless://u@h.example:443?type=ws&security=tls&host=h.example&path=%2F#N')
        self.assertEqual(sources.parse_links(base64.b64decode(payload + b'==').decode())[0]['name'], 'N')


XHTTP = {'name': 'VPN-D', 'type': 'vless', 'server': '203.0.113.9', 'port': 8443, 'uuid': 'uuid-2', 'tls': True, 'udp': True,
         'network': 'xhttp', 'servername': 'cdn.example', 'xhttp-opts': {'path': '/x', 'mode': 'stream-one'},
         'reality-opts': {'public-key': 'KEY', 'short-id': 'ab'}, 'client-fingerprint': 'chrome'}


class XhttpTests(unittest.TestCase):
    def test_shadowrocket_line_uses_native_names(self):
        import build_personal
        line = build_personal.proxy_line(XHTTP)
        self.assertEqual(line, 'VPN-D = vless, 203.0.113.9, 8443, password=uuid-2, tls=true, peer=cdn.example, obfs=xhttp, '
                               'obfs-uri=/x, obfs-host=cdn.example, reality=true, pbk=KEY, sid=ab, fp=chrome, udp=1')
        self.assertNotIn('path=', line.replace('obfs-uri=', ''))

    def test_unmapped_xhttp_options_are_refused(self):
        import build_personal
        with self.assertRaises(ValueError):
            build_personal.proxy_line(dict(XHTTP, **{'xhttp-opts': {'path': '/x', 'extra': {'downloadSettings': {}}}}))

    def test_probe_goes_through_xray_bound_to_the_physical_interface(self):
        import probing
        # Проба принимает только публичные адреса, документационный 203.0.113.0/24 она отвергает.
        route = probing.outbound(dict(XHTTP, server='9.9.9.9'), 'VPN-D', 'en0')
        stream = route['outbound']['streamSettings']
        self.assertEqual(route['type'], 'xray')
        self.assertEqual((stream['network'], stream['security'], stream['sockopt']), ('xhttp', 'reality', {'interface': 'en0'}))
        self.assertEqual(stream['xhttpSettings'], {'path': '/x', 'mode': 'stream-one'})
        self.assertEqual(stream['realitySettings']['serverName'], 'cdn.example')


@unittest.skipIf(sys.version_info < (3, 11), 'refresh и survey требуют Python 3.11')
class RefreshTests(unittest.TestCase):
    def test_pure_rekey_is_reported_as_such(self):
        diff = refresh.profile_diff(PROFILE % 'old', PROFILE % 'new')
        self.assertEqual(diff['entries_rekeyed'], ['VPN-A'])
        self.assertFalse(diff['entries_added'] or diff['entries_removed'] or diff['groups_changed'] or diff['rules_added'])
        self.assertEqual(refresh.describe_profile_diff(diff), ['новые ключи или адреса: VPN-A'])

    def test_structural_changes_are_listed_without_keys(self):
        new = (PROFILE % 'old').replace('VPN-B = vless, 192.0.2.2, 443, password=bbb\n', '') \
            .replace('AUTO = fallback, VPN-A, VPN-B', 'AUTO = fallback, VPN-A') \
            .replace('IP-CIDR,198.51.100.0/24,OPENAI,no-resolve\n', 'IP-CIDR,198.51.100.0/24,OPENAI,no-resolve\nIP-CIDR,198.51.101.0/24,OPENAI,no-resolve\n') \
            .replace('FINAL,OTHER', 'DOMAIN,example.org,DIRECT\nFINAL,OTHER')
        diff = refresh.profile_diff(PROFILE % 'old', new)
        self.assertEqual(diff['entries_removed'], ['VPN-B'])
        self.assertEqual(diff['voice_added'], 1)
        self.assertEqual(diff['rules_added'], ['DOMAIN,example.org,DIRECT'])
        text = ' '.join(refresh.describe_profile_diff(diff))
        self.assertIn('VPN-B', text)
        self.assertNotIn('password', text)

    def test_identical_and_missing_baseline(self):
        self.assertTrue(refresh.profile_diff(PROFILE % 'k', PROFILE % 'k')['identical'])
        self.assertFalse(refresh.profile_diff(None, PROFILE % 'k')['baseline'])


def row(key, median, place, passed=8, down5=20.0, down1=6.0, auto='2/2', ips=1, country='', **extra):
    provider, label = key.split(':', 1)
    return dict({'key': key, 'provider': provider, 'label': label, 'country': country, 'passed': passed, 'total': 8, 'ips': ips,
                 'median': median, 'place': place, 'down1': down1, 'down5': down5, 'auto': auto}, **extra)


@unittest.skipIf(sys.version_info < (3, 11), 'refresh и survey требуют Python 3.11')
class ProposalTests(unittest.TestCase):
    POOL = {'general': ['blanc:A', 'durev:Gone', 'blanc:B'], 'isp': ['blanc:A'], 'pinned': ['durev:Gone'],
            'subscriptions': {'public': ['blanc:A', 'blanc:Weak']}}

    def test_healthy_current_servers_stay_and_only_gaps_are_filled(self):
        rows = [row('blanc:Fast', 0.30, 'DE FRA'), row('blanc:A', 0.40, 'HR ZAG'), row('blanc:B', 0.42, 'FR CDG'),
                row('blanc:SameExit', 0.31, 'DE FRA'), row('blanc:Slow5', 0.29, 'IT MXP', down5=1.3)]
        proposal = survey.propose(rows, self.POOL, 3)
        self.assertEqual(proposal['general'], ['blanc:A', 'blanc:B', 'blanc:Fast'])
        self.assertTrue(any('durev:Gone' in note and 'закреплённый' in note for note in proposal['notes']))

    def test_much_slower_current_server_is_replaced(self):
        rows = [row('blanc:Fast', 0.30, 'DE FRA'), row('blanc:A', 0.55, 'HR ZAG'), row('blanc:B', 0.90, 'FR CDG'), row('blanc:C', 0.33, 'CH ZRH')]
        self.assertEqual(survey.propose(rows, self.POOL, 3)['general'], ['blanc:A', 'blanc:Fast', 'blanc:C'])

    def test_ai_entries_prefer_a_single_exit_address(self):
        chain = dict(chain_total=6, chain_passed=6, udp=True, chain_down=2.0)
        rows = [row('blanc:A', 0.40, 'HR ZAG', ips=1, chain_median=2.6, **chain), row('blanc:Many', 0.30, 'NL AMS', ips=7, chain_median=2.1, **chain),
                row('blanc:NoUdp', 0.35, 'FR CDG', ips=1, chain_median=2.0, **dict(chain, udp=False))]
        self.assertEqual(survey.propose(rows, self.POOL, 3)['isp_entries'], ['blanc:A', 'blanc:Many'])

    def test_weak_family_server_gets_a_replacement_from_an_unused_country(self):
        rows = [row('blanc:A', 0.40, 'HR ZAG', country='Хорватия'), row('blanc:Weak', 0.50, 'US EWR', passed=6, country='США'),
                row('blanc:Same', 0.41, 'HR ZAG', country='Хорватия'), row('blanc:Other', 0.45, 'CH ZRH', country='Швейцария')]
        change = survey.propose(rows, self.POOL, 3)['subscriptions']['public']
        self.assertEqual(change['weak'], ['blanc:Weak'])
        self.assertEqual(change['replace_with'], {'blanc:Weak': 'blanc:Other'})


if __name__ == '__main__':
    unittest.main()
