import ast
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / 'claude_code_mcp_shield'


def cli(*args):
    return subprocess.run([sys.executable, '-m', PACKAGE.name, *args], cwd=ROOT,
                          capture_output=True, text=True)


class CatalogTests(unittest.TestCase):
    def test_catalog_matches_source(self):
        emitted = set()
        for path in [*PACKAGE.glob('guards/*.py'), PACKAGE / 'policy.py', PACKAGE / 'cli.py']:
            for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    match = re.fullmatch(r'([a-z]+\.[a-z_]+): .+', node.value)
                    if match:
                        emitted.add(match[1])
                if isinstance(node, ast.Call) and getattr(node.func, 'id', '') == 'flag':
                    emitted.add(ast.literal_eval(node.args[0]))
        result = cli('rules', '--json')
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data['count'], len(emitted))
        self.assertEqual([row['rule_id'] for row in data['rules']], sorted(emitted))

    def test_table(self):
        result = cli('rules')
        self.assertEqual(result.returncode, 0)
        header, *rows = result.stdout.splitlines()
        self.assertEqual(header.split(), ['rule_id', 'layer', 'severity', 'summary'])
        self.assertTrue(rows)
        for row in rows:
            for label, field in zip(header.split(), row.split(maxsplit=3), strict=True):
                self.assertTrue(row[header.index(label):].startswith(field))

    def test_explanations(self):
        for rule, layer in [('file.private', 'files'), ('shell.pipe', 'shell'),
                            ('url.scheme', 'egress'), ('response.role', 'injection'),
                            ('config.url', 'mcp_config')]:
            with self.subTest(rule=rule):
                result = cli('explain', rule)
                self.assertEqual(result.returncode, 0)
                for text in (rule, layer, 'Severity:', 'Rationale:', 'Flagged:', 'Allowed:', 'Remediation:'):
                    self.assertIn(text, result.stdout)

    def test_unknown(self):
        result = cli('explain', 'unknown.id')
        self.assertEqual((result.returncode, result.stdout), (2, ''))
        self.assertIn('unknown rule', result.stderr.lower())


class ActionTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name, 'work')
        self.root.mkdir()
        self.config = self.root / '.mcp.json'
        self.config.write_text('{"servers":{"docs":{"command":"npx"}}}')

    def action(self, config='.mcp.json', fmt='sarif', threshold='high', output=''):
        return subprocess.run([sys.executable, '-I', '-S', ROOT / '.github/action.py',
                               config, fmt, threshold, output], cwd=self.root.parent,
                              env=dict(os.environ, GITHUB_WORKSPACE=str(self.root)),
                              capture_output=True, text=True)

    def reject(self, **kwargs):
        result = self.action(**kwargs)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (2, '', 'shield: invalid action input or configuration\n'))

    def test_paths(self):
        outside = self.root.parent / 'private.json'
        outside.write_bytes(self.config.read_bytes())
        for value in ('../private.json', str(outside), '../work/.mcp.json', '..\\private.json', '.'):
            self.reject(config=value)
            self.reject(output=value)
        self.reject(output='.mcp.json')
        self.assertEqual(outside.read_bytes(), self.config.read_bytes())

    def test_symlinks(self):
        paths = ['dir/.mcp.json']
        try:
            (self.root / 'link').symlink_to(self.config)
            paths.append('link')
            (self.root / 'dir').symlink_to(self.root, target_is_directory=True)
        except OSError as error:
            if getattr(error, 'winerror', None) != 1314:
                raise
            # Directory junctions are reparse points available without Developer Mode.
            import _winapi
            _winapi.CreateJunction(str(self.root), str(self.root / 'dir'))
            self.addCleanup((self.root / 'dir').rmdir)
        for path in paths:
            self.reject(config=path)
            self.reject(output=path)
        self.reject(output='dir/report')

    def test_options(self):
        for value in ('', 'JSON', 'high ', '--help', 'text;'):
            self.reject(fmt=value)
            self.reject(threshold=value)

    def test_report_and_threshold(self):
        result = self.action(output='audit report.sarif')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))
        report = json.loads((self.root / 'audit report.sarif').read_text())
        self.assertEqual(report['runs'][0]['results'][0]['ruleId'], 'config.npx')
        self.assertEqual(self.action(fmt='text', threshold='medium').returncode, 1)
        self.assertEqual(self.action(fmt='json', threshold='none').returncode, 0)

    def test_bad_config(self):
        self.config.write_text('private content')
        self.reject(output='audit.json')
        self.assertFalse((self.root / 'audit.json').exists())


class DemoTests(unittest.TestCase):
    def test_svg(self):
        svg = ET.parse(ROOT / 'assets/demo.svg').getroot()
        self.assertEqual([svg.get(k) for k in ('width', 'height', 'viewBox')],
                         ['820', '380', '0 0 820 380'])
        for node in svg.iter():
            self.assertNotIn(node.tag.split('}')[-1], ('script', 'foreignObject', 'image'))
            for value in [*node.attrib.values(), node.text or '']:
                self.assertNotRegex(value, r'https?://|url\(|@import')
        for text in ('@keyframes', 'prefers-reduced-motion', 'file.private', 'v1.3.0', 'PASS', 'sarif'):
            self.assertIn(text, ''.join(svg.itertext()))
