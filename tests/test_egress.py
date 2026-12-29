import unittest

from claude_code_mcp_shield.guards.egress import validate_egress_url as check
from claude_code_mcp_shield.policy import evaluate_pre


class EgressTests(unittest.TestCase):
    def reject(self, *hosts):
        for host in hosts:
            self.assertTrue(check('https://' + host), host)

    def test_https(self):
        self.assertIsNone(check('HTTPS://Docs.example.org:443/path?q=한글', {'docs.example.org'}))

    def test_allowlist(self):
        self.assertTrue(check('https://docs.example.org.evil.com', {'docs.example.org'}))
        self.assertTrue(check('https://example.org', set()))

    def test_schemes(self):
        for scheme in ('http', 'file', 'gopher', 'ftp', 'javascript', 'data'):
            self.assertTrue(check(scheme + '://example.org'))

    def test_authority(self):
        self.reject('user:pass@example.org', 'example.org\\@evil.org', 'exаmple.org',
                    'example.org.', 'ex\nample.org', 'ex ample.org', 'example.org/\0', 'a..org')

    def test_ports(self):
        for port in ['', '0', '65536', 'abc', '-1']:
            self.reject('example.org:' + port)

    def test_ipv4(self):
        self.reject('2130706433', '0x7f000001', '0177.0.0.1', '127.1', '0', '10.0.0.1',
                    '224.0.0.1', '8.8.8.8', '169.254.169.254', '127.0.0.1', 'localhost')

    def test_ipv6(self):
        self.reject('[::1]', '[fe80::1%25eth0]', '[fc00::1]', '[::ffff:127.0.0.1]',
                    '[::ffff:7f00:1]', '[::ffff:169.254.169.254]', '[broken')

    def test_nested(self):
        self.assertTrue(evaluate_pre({'tool_name': 'mcp__a__b', 'tool_input': {
            'items': [{'url': 'http://example.org'}]}}))
        self.assertIsNone(evaluate_pre({'tool_name': 'WebFetch', 'tool_input': {'url': 'https://example.org'}}))
