import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from claude_code_mcp_shield.guards.mcp_config import audit_mcp_config, create_lock, verify_lock


class ConfigTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name, 'claude_desktop_config.json')
        self.lock = self.path.with_suffix('.lock')

    def write(self, **servers):
        self.path.write_text(json.dumps({'mcpServers': servers}), encoding='utf-8')

    def test_pinned(self):
        for cmd, spec in [('npx', '@scope/pkg@1.2.3'), ('npx', 'pkg@1.2.3'), ('uvx', 'pkg==1.0')]:
            self.write(a={'command': cmd, 'args': [spec]})
            self.assertEqual([], audit_mcp_config(self.path))

    def test_unpinned(self):
        for cmd, spec in [('npx', '@scope/pkg'), ('npx', 'pkg@latest'), ('uvx', 'pkg')]:
            self.write(a={'command': cmd, 'args': ['-y', spec]})
            self.assertEqual(1, len(audit_mcp_config(self.path)))

    def test_endpoint(self):
        self.write(a={'url': 'http://example.org'}, b={'url': 'http://169.254.169.254'})
        self.assertEqual(2, len(audit_mcp_config(self.path)))

    def test_redaction(self):
        for prefix in ['sk-', 'ghp_', 'AKIA', 'AIza']:
            marker = prefix + 'synthetic'
            self.write(a={'env': {'VALUE': marker}})
            findings = audit_mcp_config(self.path)
            self.assertTrue(findings)
            self.assertNotIn(marker, str(findings) + str(create_lock(self.path)))

    def test_canonical(self):
        self.write(a={'args': [], 'command': 'a'}, b={})
        before = create_lock(self.path)
        self.write(b={}, a={'command': 'a', 'args': []})
        self.assertEqual(before, create_lock(self.path))
        self.assertEqual(64, len(before['servers']['a']))

    def test_drift(self):
        self.write(a={}, b={})
        self.lock.write_text(json.dumps(create_lock(self.path)))
        self.assertFalse(verify_lock(self.path, self.lock)['drift'])
        self.write(a={'args': ['changed']}, c={})
        self.assertEqual({'drift': True, 'removed': ['b'], 'added': ['c'], 'modified': ['a']},
                         verify_lock(self.path, self.lock))

    def test_invalid(self):
        self.path.write_text('{"mcpServers":[],"mcpServers":{}}')
        with self.assertRaises(ValueError):
            create_lock(self.path)
