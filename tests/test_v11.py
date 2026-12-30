import io
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import unquote

from claude_code_mcp_shield import __version__
from claude_code_mcp_shield.cli import main
from claude_code_mcp_shield.guards.mcp_config import (
    audit_mcp_config, create_lock, format_sarif, verify_lock,
)


class Workspace(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name, 'project')
        self.root.mkdir()
        self.path = self.root / 'config.json'
        self.lock = self.root / 'lock.json'

    def write(self, **data):
        self.path.write_text(json.dumps(data), encoding='utf-8')

    def run_cli(self, *args, event=None):
        stdin = io.TextIOWrapper(io.BytesIO(json.dumps(event).encode()))
        with stdin, patch('sys.stdin', stdin), patch('sys.stdout', new_callable=io.StringIO) as out:
            code = main(list(args))
            return code, out.getvalue()


class AuditTests(Workspace):
    def audit(self, *args):
        return self.run_cli('audit-config', str(self.path), *args)

    def test_vscode_packages(self):
        self.write(servers={'a': {'command': 'uvx'}, 'b': {'command': 'npx'}})
        self.assertEqual([('config.uvx', 'medium'), ('config.npx', 'medium')],
                         [(f['rule'], f['severity']) for f in audit_mcp_config(self.path)])

    def test_vscode_drift(self):
        self.write(servers={'docs': {}})
        self.lock.write_text(json.dumps(create_lock(self.path)))
        self.assertFalse(verify_lock(self.path, self.lock)['drift'])
        self.write(servers={'docs': {'command': 'new'}})
        self.assertEqual(['docs'], verify_lock(self.path, self.lock)['modified'])

    def test_dual_audit(self):
        group = {'docs': {'command': 'uvx'}}
        self.write(servers=group, mcpServers=group)
        self.assertEqual({'servers:docs', 'mcpServers:docs'},
                         {f['server'] for f in audit_mcp_config(self.path)})

    def test_dual_lock(self):
        self.write(servers={'a': {}}, mcpServers={'a': {}})
        self.lock.write_text(json.dumps(create_lock(self.path)))
        self.write(servers={'a': {}}, mcpServers={'a': {'command': 'new'}})
        self.assertEqual(['mcpServers:a'], verify_lock(self.path, self.lock)['modified'])

    def test_invalid_second_map(self):
        self.write(mcpServers={}, servers=[])
        with self.assertRaises(ValueError):
            create_lock(self.path)

    def test_http_severity(self):
        for host, severity in [('127.0.0.1', 'medium'), ('[::1]', 'medium'),
                               ('example.org', 'high'), ('169.254.169.254', 'high')]:
            self.write(servers={'a': {'url': 'http://' + host}})
            self.assertEqual(severity, audit_mcp_config(self.path)[0]['severity'])

    def test_secret_redaction(self):
        marker = 'ghp_' + 'synthetic'
        self.write(servers={marker: {'headers': {'Authorization': marker}}})
        findings = audit_mcp_config(self.path)
        self.assertEqual('high', findings[0]['severity'])
        for fmt in ('text', 'json', 'sarif'):
            self.assertNotIn(marker, self.audit('--format', fmt)[1])

    def test_github_pat_in_env_or_name(self):
        marker = 'github_pat_synthetic'
        for servers in ({'docs': {'env': {'TOKEN': marker}}}, {marker: {}}):
            with self.subTest(in_name=marker in servers):
                self.write(servers=servers)
                findings = audit_mcp_config(self.path)
                self.assertEqual([('config.secret', 'high')],
                                 [(f['rule'], f['severity']) for f in findings])
                if marker in servers:
                    self.assertEqual('[REDACTED]', findings[0]['server'])
                for fmt in ('text', 'json', 'sarif'):
                    code, output = self.audit('--format', fmt, '--fail-on', 'high')
                    self.assertEqual(1, code)
                    self.assertNotIn(marker, output)

    def test_sarif_masks_filename(self):
        self.path = self.root / 'github_pat_synthetic.json'
        self.write(servers={'docs': {'command': 'npx'}})
        _, output = self.audit('--format', 'sarif')
        result = json.loads(output)['runs'][0]['results'][0]
        location = result['locations'][0]['physicalLocation']
        self.assertTrue(unquote(location['artifactLocation']['uri']).endswith('/[REDACTED].json'))
        self.assertNotIn('github_pat_synthetic', output)

    def test_lock_rejects_secret_name(self):
        self.write(servers={'ghp_synthetic': {}})
        with self.assertRaisesRegex(ValueError, '^config contains a credential-like server name$'):
            create_lock(self.path)

    def test_verify_masks_legacy_names_after_comparison(self):
        old = {'sha256': 'old', 'servers': {'ghp_synthetic': 'a', 'ghp_other': 'b'}}
        self.lock.write_text(json.dumps(old))
        self.write(servers={'ghp_other': {}, 'ghp_new': {}})
        self.assertEqual({'drift': True, 'added': ['[REDACTED]'], 'removed': ['[REDACTED]'],
                          'modified': ['[REDACTED]']}, verify_lock(self.path, self.lock))

    def test_sarif_structure(self):
        self.write(servers={'docs': {'command': 'npx'}})
        report = format_sarif(audit_mcp_config(self.path), '.vscode/mcp.json')
        self.assertIn('2.1.0', report['$schema'])
        self.assertEqual('2.1.0', report['version'])
        run = report['runs'][0]
        driver = run['tool']['driver']
        self.assertEqual('claude-code-mcp-shield', driver['name'])
        self.assertEqual(__version__, driver['version'])
        result = run['results'][0]
        self.assertEqual(driver['rules'][0]['id'], result['ruleId'])
        self.assertTrue(result['message']['text'])
        location = result['locations'][0]['physicalLocation']
        self.assertEqual('.vscode/mcp.json', location['artifactLocation']['uri'])

    def test_sarif_levels_and_unique_rules(self):
        findings = [dict(rule='config.url', message='endpoint', severity=s)
                    for s in ('high', 'medium', 'low')]
        run = format_sarif(findings, 'config.json')['runs'][0]
        self.assertEqual(1, len(run['tool']['driver']['rules']))
        self.assertEqual(['error', 'warning', 'note'], [r['level'] for r in run['results']])

    def test_sarif_cli(self):
        self.write(servers={'docs': {'command': 'npx'}})
        code, output = self.audit('--format', 'sarif')
        self.assertEqual(0, code)
        self.assertEqual('config.npx', json.loads(output)['runs'][0]['results'][0]['ruleId'])

    def test_medium_thresholds(self):
        self.write(servers={'a': {'command': 'uvx'}})
        for threshold, expected in [('none', 0), ('low', 1), ('medium', 1), ('high', 0)]:
            self.assertEqual(expected, self.audit('--fail-on', threshold)[0])

    def test_high_threshold(self):
        self.write(servers={'a': {'url': 'http://example.org'}})
        self.assertEqual(1, self.audit('--format', 'sarif', '--fail-on', 'high')[0])
        self.assertEqual(0, self.audit()[0])

    def test_clean_threshold(self):
        self.write(servers={})
        self.assertEqual(0, self.audit('--fail-on', 'low')[0])

    def test_json_compatibility(self):
        self.write(servers={'a': {'command': 'npx'}})
        self.assertEqual(self.audit('--format', 'json'), self.audit('--json', '--fail-on', 'none'))
        self.assertEqual(1, self.audit('--json')[0])


class PolicyTests(Workspace):
    def hook(self, tool='Read', **inputs):
        code, output = self.run_cli('hook-pre', '--workspace', str(self.root), '--policy', str(self.path),
                                    event={'tool_name': tool, 'tool_input': inputs})
        self.assertEqual(0, code)
        if not output:
            return ''
        result = json.loads(output)['hookSpecificOutput']
        self.assertEqual('deny', result['permissionDecision'])
        return result['permissionDecisionReason'].split(':')[0]

    def test_allowed_host(self):
        self.write(allowed_hosts=['Docs.example.org'])
        self.assertEqual('', self.hook('WebFetch', url='https://docs.example.org/'))
        self.assertEqual('url.scheme', self.hook('WebFetch', url='http://docs.example.org'))

    def test_nested_mcp_host(self):
        self.write(allowed_hosts=['docs.example.org'])
        self.assertEqual('url.policy', self.hook('mcp__docs__get', items=[{'url': 'https://other.org'}]))

    def test_empty_hosts(self):
        self.write(allowed_hosts=[])
        self.assertEqual('url.policy', self.hook('WebFetch', url='https://docs.example.org'))

    def test_substring(self):
        self.write(extra_blocked_paths=['internal/'])
        self.assertEqual('file.policy', self.hook(file_path='src/internal/file.txt'))

    def test_glob(self):
        self.write(extra_blocked_paths=['*.log'])
        self.assertEqual('file.policy', self.hook('Glob', pattern='build/*.log'))

    def test_exact_exception(self):
        self.write(extra_blocked_paths=['*.env'], allow_paths=['fixtures/fake.env'])
        self.assertEqual('', self.hook(file_path='fixtures/fake.env'))
        self.assertEqual('file.policy', self.hook(file_path='other/fake.env'))

    def test_private_exception(self):
        self.write(allow_paths=['fixtures/.env'])
        self.assertEqual('', self.hook(file_path=str(self.root / 'fixtures/.env')))
        self.assertEqual('file.private', self.hook(file_path='.env'))

    def test_traversal(self):
        self.write(allow_paths=['escape.env'])
        self.assertEqual('file.escape', self.hook(file_path='../escape.env'))

    def test_parent_segments_disable_allow_paths(self):
        self.write(allow_paths=['.env'])
        (self.root / 'tests').mkdir()
        self.assertEqual('', self.hook(file_path='.env'))
        for parent in ('tests/..', r'tests\..'):
            for cwd, path in ((f'{self.root}/{parent}', '.env'), (self.root, parent + '/.env')):
                with self.subTest(cwd=cwd, path=path):
                    event = {'cwd': str(cwd), 'tool_name': 'Read', 'tool_input': {'file_path': path}}
                    code, output = self.run_cli('hook-pre', '--workspace', str(self.root),
                                                '--policy', str(self.path), event=event)
                    self.assertEqual(0, code)
                    self.assertIn('file.private', output)

    def test_remote_and_device(self):
        self.write(allow_paths=['fake.env'])
        for path in (r'\\server\share\fake.env', r'\\.\fake.env', '//server/share/fake.env'):
            self.assertEqual('file.remote', self.hook(file_path=path))

    def test_null(self):
        self.write(allow_paths=['fake.env'])
        self.assertEqual('file.invalid', self.hook(file_path='fake.env\0'))

    def test_link_escape(self):
        outside = self.root.parent / 'outside'
        outside.mkdir()
        link = self.root / 'fixtures'
        if os.name == 'nt':
            subprocess.run(['cmd', '/d', '/c', 'mklink', '/J', link, outside], check=True, capture_output=True)
        else:
            link.symlink_to(outside, target_is_directory=True)
        self.write(allow_paths=['fixtures/fake.env'])
        self.assertEqual('file.escape', self.hook(file_path='fixtures/fake.env'))

    def test_invalid_exception(self):
        for path in ('../escape.env', '//server/share', 'fake\0.env', 'C:/fake.env', '*.env'):
            self.write(allow_paths=[path])
            self.assertEqual('policy.invalid', self.hook(file_path='README.md'))

    def test_bad_schema(self):
        for data in ({'unknown': []}, {'allowed_hosts': 'docs.org'}, {'allow_paths': [1]},
                     {'extra_blocked_paths': None}, {'allowed_hosts': ['127.0.0.1']}):
            self.write(**data)
            self.assertEqual('policy.invalid', self.hook(file_path='README.md'))

    def test_missing_policy(self):
        self.assertEqual('policy.invalid', self.hook(file_path='README.md'))

    def test_unreadable_policy(self):
        self.path.mkdir()
        self.assertEqual('policy.invalid', self.hook(file_path='README.md'))

    def test_bad_json(self):
        for text in ('{', '[]', '{"allow_paths":[],"allow_paths":[]}'):
            self.path.write_text(text)
            self.assertEqual('policy.invalid', self.hook(file_path='README.md'))

    def test_post_policy(self):
        args = ('hook-post', '--policy', str(self.path))
        event = {'tool_response': 'done'}
        self.assertIn('policy.invalid', self.run_cli(*args, event=event)[1])
        self.write(allowed_hosts=[])
        self.assertEqual((0, ''), self.run_cli(*args, event=event))
