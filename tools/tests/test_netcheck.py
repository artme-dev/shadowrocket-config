"""Сценарии сбоев для вывода netcheck. Сеть не используется: строки отчёта синтетические."""
import contextlib
import io
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import netcheck
import probing

EXIT = '203.0.113.7'
HOME = '198.51.100.20'
CHAIN = {'isp_entries': ['VPN-A', 'VPN-B'], 'expected': {'OPENAI': EXIT, 'CLAUDE': EXIT},
         'settings': {'rotation': {'priority': ['VPN-A', 'VPN-P', 'VPN-B']},
                      'servers': [{'name': 'VPN-A', 'provider': 'blanc'}, {'name': 'VPN-B', 'provider': 'blanc'},
                                  {'name': 'VPN-P', 'provider': 'durev', 'pinned': True}]}}


def conclude(rows):
    report = netcheck.Report()
    with contextlib.redirect_stdout(io.StringIO()):
        for layer, name, ok, extra in rows:
            report.add(layer, name, ok, **extra)
    return ' '.join(netcheck.verdict(report, {'chain': CHAIN}))


def link(internet=True, router=True, interface=True):
    return [('link', 'Сетевой интерфейс', interface, {}), ('link', 'Роутер 192.0.2.1', router, {}),
            ('link', 'DNS мимо VPN', internet, {}), ('link', 'Интернет напрямую', internet, {})]


def live(openai=True, claude=True, other=True, tunnel=True, wrong=False, udp=True):
    rows = [('live', 'Shadowrocket', True, {}), ('live', 'Туннель', tunnel, {})]
    if tunnel:
        rows += [('live', 'chatgpt.com', openai and not wrong, {'route': 'OPENAI', 'observed': HOME if wrong else EXIT, 'wrong_exit': wrong}),
                 ('live', 'api.anthropic.com', claude, {'route': 'CLAUDE', 'observed': EXIT}),
                 ('live', 'правило OTHER', other, {'route': 'OTHER'}),
                 ('live', 'UDP через цепочку (голос)', udp, {})]
    return rows


def entries(**state):
    return [('entries', name, ok, {'entry': name}) for name, ok in state.items()]


def chains(**state):
    return [('chain', name + ' → ISP', ok, {'entry': name}) for name, ok in state.items()]


class VerdictTests(unittest.TestCase):
    def test_healthy(self):
        text = conclude(link() + live() + entries(**{'VPN-A': True, 'VPN-B': True}) + chains(**{'VPN-A': True}))
        self.assertIn('Всё проверенное работает', text)

    def test_no_interface_blames_the_mac_not_the_vpn(self):
        self.assertIn('Нет сети на самом Mac', conclude(link(interface=False, router=False, internet=False)))

    def test_router_unreachable(self):
        self.assertIn('не видит роутер', conclude(link(router=False, internet=False)))

    def test_provider_outage(self):
        self.assertIn('у провайдера', conclude(link(internet=False)))

    def test_router_ignoring_ping_is_not_an_outage(self):
        text = conclude(link(router=False) + live() + chains(**{'VPN-A': True}))
        self.assertIn('Всё проверенное работает', text)

    def test_tunnel_down_with_healthy_chain(self):
        text = conclude(link() + live(tunnel=False) + entries(**{'VPN-A': True}) + chains(**{'VPN-A': True}))
        self.assertIn('Shadowrocket не подключён', text)
        self.assertIn('после включения VPN', text)

    def test_wrong_exit_is_called_out(self):
        text = conclude(link() + live(wrong=True))
        self.assertIn('ВНИМАНИЕ', text)
        self.assertIn(HOME, text)

    def test_primary_entry_dead_reserve_works(self):
        text = conclude(link() + live(openai=False, claude=False) + entries(**{'VPN-A': False, 'VPN-B': True})
                        + chains(**{'VPN-A': False, 'VPN-B': True}))
        self.assertIn('переключи ISP-ENTRY на VPN-B', text)

    def test_isp_exit_down_behind_working_entries(self):
        text = conclude(link() + live(openai=False, claude=False) + entries(**{'VPN-A': True, 'VPN-B': True})
                        + chains(**{'VPN-A': False, 'VPN-B': False}))
        self.assertIn('ISP-выход не отвечает', text)
        self.assertNotIn('переключи', text)

    def test_app_side_fault_when_isolated_chain_works(self):
        text = conclude(link() + live(openai=False) + entries(**{'VPN-A': True}) + chains(**{'VPN-A': True}))
        self.assertIn('Дело в приложении или профиле', text)

    def test_stale_profile_detected_by_fresh_keys(self):
        text = conclude(link() + live(openai=False, claude=False) + entries(**{'VPN-A': False, 'VPN-B': False})
                        + chains(**{'VPN-A': False, 'VPN-B': False}) + [('fresh', 'VPN-A', True, {'entry': 'VPN-A'})])
        self.assertIn('Профиль устарел', text)
        self.assertIn('VPN-A', text)

    def test_dead_pinned_reserve_does_not_alarm_but_explains(self):
        text = conclude(link() + live() + entries(**{'VPN-A': True, 'VPN-B': True, 'VPN-P': False}) + chains(**{'VPN-A': True}))
        self.assertIn('закреплены снимком', text)
        self.assertIn('Сейчас это не мешает', text)

    def test_other_traffic_stuck_on_auto(self):
        text = conclude(link() + live(other=False) + entries(**{'VPN-A': True, 'VPN-B': True}) + chains(**{'VPN-A': True}))
        self.assertIn('вместо AUTO', text)

    def test_udp_only_failure_mentions_voice(self):
        text = conclude(link() + live(udp=False) + chains(**{'VPN-A': True}))
        self.assertIn('голос', text)


class ParsingTests(unittest.TestCase):
    def test_trace_and_plain_bodies(self):
        self.assertEqual(netcheck.seen_ip({'rc': 0, 'http': 200, 'body': 'fl=1\nip=203.0.113.7\nloc=HR'}), EXIT)
        self.assertEqual(netcheck.seen_ip({'rc': 0, 'http': 200, 'body': '203.0.113.7\n'}), EXIT)
        self.assertIsNone(netcheck.seen_ip({'rc': 0, 'http': 403, 'body': 'ip=203.0.113.7'}))
        self.assertIsNone(netcheck.seen_ip({'rc': 0, 'http': 200, 'body': '<html>challenge</html>'}))

    def test_dns_answer_with_cname_before_address(self):
        class FakeSocket:
            def __enter__(self): return self
            def __exit__(self, *_): return False
            def settimeout(self, _): pass
            def sendto(self, query, _): self.query = query
            def recvfrom(self, _):
                question = self.query[12:]
                cname = b'\xc0\x0c' + struct.pack('!HHIH', 5, 1, 60, 4) + b'\x01a\xc0\x0c'
                address = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes([203, 0, 113, 7])
                return self.query[:2] + b'\x81\x80\x00\x01\x00\x02\x00\x00\x00\x00' + question + cname + address, None
        with patch.object(probing, 'bound_socket', return_value=FakeSocket()):
            self.assertEqual(probing.dns_a('example.com', '192.0.2.53'), [EXIT])


if __name__ == '__main__':
    unittest.main()
