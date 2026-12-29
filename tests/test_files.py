from pathlib import Path
import tempfile
import unittest

from claude_code_mcp_shield.guards.files import inspect_file_path as inspect
from claude_code_mcp_shield.policy import evaluate_pre


class FileTests(unittest.TestCase):
    def test_examples(self):
        for name in ['.env.example', '.env.sample', '.env.template', 'src/app.py', 'README.md']:
            self.assertIsNone(inspect(name), name)

    def test_private(self):
        for name in ['.env', '.ENV.prod', '~/.ssh/config', r'~\.AWS\config', '.gnupg/x',
                     '.kube/config', 'id_rsa', 'id_ed25519', 'id_ecdsa', 'a.PEM', 'b.key',
                     'credentials.json', 'Cookies', 'Login Data', '/etc/shadow', '/etc/sudoers']:
            self.assertTrue(inspect(name), name)

    def test_devices(self):
        for name in [r'\\host\share', r'\\.\disk', r'\\?\C:\x', 'a\0b']:
            self.assertTrue(inspect(name))

    def test_prefix(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder, 'repo')
            self.assertTrue(inspect('../repo2/x', base))
            self.assertTrue(inspect(r'..\x', base))
            self.assertIsNone(inspect('src/../app.py', base))

    def test_link(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder, 'repo')
            root.mkdir()
            try:
                (root / 'alias').symlink_to(folder, target_is_directory=True)
            except OSError as err:
                if getattr(err, 'winerror', None) != 1314:
                    raise
                # Windows can create local directory junctions without symlink privileges.
                import _winapi
                _winapi.CreateJunction(folder, str(root / 'alias'))
            self.assertTrue(inspect('alias/file', root))

    def test_routing(self):
        for tool in ['Read', 'Write', 'Edit', 'MultiEdit', 'Glob', 'Grep']:
            self.assertTrue(evaluate_pre({'tool_name': tool, 'tool_input': {'path': '.env'}}))

    def test_search(self):
        self.assertTrue(evaluate_pre({'tool_name': 'Glob', 'tool_input': {'pattern': '**/.env'}}))
        self.assertIsNone(evaluate_pre({'tool_name': 'Grep', 'tool_input': {'pattern': '.env'}}))

    def test_cwd(self):
        self.assertTrue(evaluate_pre({'tool_name': 'Read', 'cwd': str(Path.cwd()),
                                      'tool_input': {'file_path': '../other'}}))
