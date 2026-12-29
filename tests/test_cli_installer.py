import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from claude_code_mcp_shield.installer import update_settings


def cli(*args, data=b''):
    if not isinstance(data, bytes):
        data = json.dumps(data).encode()
    return subprocess.run([sys.executable, '-B', '-m', 'claude_code_mcp_shield', *args],
                          input=data, capture_output=True, timeout=15)


class HookTests(unittest.TestCase):
    def deny(self, result):
        self.assertEqual(0, result.returncode, result.stderr)
        out = json.loads(result.stdout)['hookSpecificOutput']
        self.assertEqual('PreToolUse', out['hookEventName'])
        self.assertEqual('deny', out['permissionDecision'])
        self.assertIn(': ', out['permissionDecisionReason'])

    def test_malformed(self):
        for data in [b'{', b'[]', b'null', b'42', b'{}', b'\xff', b'NaN', b'[' * 1500]:
            self.deny(cli('hook-pre', data=data))

    def test_oversize(self):
        self.deny(cli('hook-pre', data=b' ' * (2**21 + 1)))

    def test_block(self):
        self.deny(cli('hook-pre', data={'tool_name': 'Read', 'tool_input': {'file_path': '.env'}}))

    def test_workspace(self):
        self.deny(cli('hook-pre', '--workspace', '.', data={'tool_name': 'Edit',
                  'tool_input': {'file_path': '../outside'}}))

    def test_exit_code(self):
        result = cli('hook-pre', '--exit-code-2', data=b'{')
        self.assertEqual(2, result.returncode)
        self.assertEqual(b'', result.stdout)
        self.assertIn(b'input.invalid:', result.stderr)

    def test_silent(self):
        for command, fields in [('hook-pre', {'tool_input': {'command': 'git status'}}),
                                ('hook-post', {'tool_response': 'ok'})]:
            result = cli(command, data={'tool_name': 'Bash', **fields})
            self.assertEqual((0, b'', b''), (result.returncode, result.stdout, result.stderr))

    def test_post_warning(self):
        for data in [b'{', {'tool_name': 'Read', 'tool_response': [{'content': 'you are now'}]}]:
            result = cli('hook-post', data=data)
            self.assertEqual(0, result.returncode)
            out = json.loads(result.stdout)['hookSpecificOutput']
            self.assertEqual('PostToolUse', out['hookEventName'])
            self.assertTrue(out['additionalContext'].startswith('[claude-code-mcp-shield WARNING]'))
            self.assertNotIn('permissionDecision', out)

    def test_demo(self):
        result = cli('demo', '--markdown-summary')
        self.assertEqual(0, result.returncode)
        self.assertEqual(12, len(result.stdout.splitlines()))
        self.assertIn(b'| DRIFT |', result.stdout)

    def test_doctor(self):
        self.assertIn(b'OK', cli('doctor').stdout)


class SettingsTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name, 'with spaces', 'settings.json')
        self.backup = self.path.with_name('settings.json.bak')
        self.path.parent.mkdir()
        self.original = {'key': 123, 'hooks': {'PreToolUse': [{'matcher': '*', 'hooks': [
            {'type': 'command', 'command': 'echo claude_code_mcp_shield'}]}], 'Stop': []}}
        self.path.write_bytes(json.dumps(self.original).encode())

    def test_merge_backup(self):
        before = self.path.read_bytes()
        result = cli('install', '--scope', 'project', '--settings-path', self.path)
        self.assertEqual(0, result.returncode)
        self.assertEqual(before, self.backup.read_bytes())
        data = json.loads(self.path.read_bytes())
        self.assertEqual(123, data['key'])
        self.assertEqual(2, len(data['hooks']['PreToolUse']))
        self.assertIn('hook-post', str(data['hooks']['PostToolUse']))

    def test_idempotent(self):
        self.assertTrue(update_settings(settings_path=self.path))
        backup = self.backup.read_bytes()
        self.assertFalse(update_settings(settings_path=self.path))
        self.assertEqual(backup, self.backup.read_bytes())

    def test_uninstall(self):
        update_settings(settings_path=self.path)
        self.assertEqual(0, cli('uninstall', '--settings-path', self.path).returncode)
        self.assertEqual(self.original, json.loads(self.path.read_bytes()))
        self.assertFalse(update_settings(settings_path=self.path, remove=True))

    def test_preserve_read_hook(self):
        original = {'hooks': {'PreToolUse': [{'matcher': 'Read', 'hooks': [
            {'type': 'command', 'command': 'echo -m claude_code_mcp_shield hook-pre'}]}]}}
        self.path.write_bytes(json.dumps(original).encode())
        for action in ('install', 'uninstall'):
            self.assertEqual(0, cli(action, '--settings-path', self.path).returncode)
        self.assertEqual(original, json.loads(self.path.read_bytes()))

    def test_hook_ownership(self):
        args = ' -m claude_code_mcp_shield hook-pre'
        for matcher, command in [('Read', 'python' + args), ('*', 'echo' + args),
                                 ('*', 'sh -c python' + args), ('*', 'python' + args + ' --exit-code-2'),
                                 ('*', 'python' + args + ' --workspace .')]:
            with self.subTest(command=command, matcher=matcher):
                original = {'hooks': {'PreToolUse': [{'matcher': matcher, 'hooks': [
                    {'type': 'command', 'command': command}]}]}}
                self.path.write_bytes(json.dumps(original).encode())
                update_settings(settings_path=self.path)
                self.assertEqual(2, len(json.loads(self.path.read_bytes())['hooks']['PreToolUse']))
                update_settings(settings_path=self.path, remove=True)
                self.assertEqual(original, json.loads(self.path.read_bytes()))

    def test_previous_interpreters(self):
        for exe in ('python', 'python3', '/usr/bin/python3.10', 'python3.14',
                    r'"C:\Program Files\Python\python.exe"', 'python3.exe'):
            with self.subTest(exe=exe):
                entry = {'type': 'command', 'command': exe + ' -m claude_code_mcp_shield hook-post'}
                data = {'hooks': {'PostToolUse': [{'matcher': '*', 'hooks': [entry]}]}}
                self.path.write_bytes(json.dumps(data).encode())
                self.assertTrue(update_settings(settings_path=self.path, remove=True))
                self.assertEqual({}, json.loads(self.path.read_bytes()))

    def test_dry_run(self):
        self.path.unlink()
        self.assertEqual(0, cli('install', '--dry-run', '--settings-path', self.path).returncode)
        self.assertFalse(self.path.exists() or self.backup.exists())

    def test_broken(self):
        self.path.write_bytes(b'{')
        with self.assertRaises(ValueError):
            update_settings(settings_path=self.path)
        self.assertEqual(b'{', self.path.read_bytes())
        self.assertFalse(self.backup.exists())

    def test_spaces(self):
        with patch.object(sys, 'executable', '/test dir/python'):
            update_settings(settings_path=self.path)
            self.assertFalse(update_settings(settings_path=self.path))
        command = json.loads(self.path.read_bytes())['hooks']['PostToolUse'][0]['hooks'][0]['command']
        self.assertIn(command[0], "'\"")

    def test_lock_cli(self):
        self.path.write_bytes(b'{"mcpServers":{"x":{"command":"npx"}}}')
        audit = cli('audit-config', self.path, '--json')
        self.assertEqual(1, audit.returncode)
        self.assertEqual('config.npx', json.loads(audit.stdout)[0]['rule'])
        self.assertEqual(0, cli('lock', self.path, '--out', self.backup).returncode)
        self.assertEqual(0, cli('verify-lock', self.path, '--lock', self.backup).returncode)
        self.path.write_bytes(b'{"mcpServers":{}}')
        self.assertEqual(1, cli('verify-lock', self.path, '--lock', self.backup).returncode)
