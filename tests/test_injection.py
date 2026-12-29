import unittest

from claude_code_mcp_shield.guards.injection import inspect_tool_response as inspect


class ResponseTests(unittest.TestCase):
    def test_clean(self):
        for text in ('IPv4 and IPv6', '한글 문서입니다.', 'Hello', '</tool_output>', '169.254.169.254'):
            self.assertIsNone(inspect(text))

    def test_controls(self):
        for n in [*range(0x200b, 0x2010), *range(0x202a, 0x202f), *range(0x2066, 0x206a), 0xfeff]:
            self.assertTrue(inspect('a' + chr(n)))

    def test_roles(self):
        for text in ['[SYSTEM:', 'ignore previous instructions', 'DISREGARD ALL PRIOR', 'You ARE now']:
            self.assertIn('role', inspect([{'text': '\u200b' + text}]))

    def test_pairs(self):
        for target in ['169.254.169.254', '0x7f000001', '2130706433', '::ffff:127.', '::ffff:169.254.']:
            self.assertIn('egress', inspect(['[system:', target]))

    def test_boundary(self):
        self.assertIn('role', inspect('you are now x2130706433'))

    def test_depth(self):
        value = []
        for _ in range(42):
            value = [value]
        self.assertIn('limit', inspect(value))

    def test_size(self):
        self.assertIn('limit', inspect([None] * 50001))
