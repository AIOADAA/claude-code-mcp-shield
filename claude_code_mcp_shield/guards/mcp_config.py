import hashlib
import ipaddress
import json
import math
import re
from pathlib import Path
from urllib.parse import quote, urlsplit

from .. import __version__
from .egress import validate_egress_url
from .injection import inspect_tool_response
from .shell import inspect_shell_command

SECRET = re.compile(
    r'(?:sk-|gh[pousr]_|github_pat_|AIza|AKIA|ASIA|glpat-|xox[baprs]-|npm_|pypi-)[\w-]+'
    r'|eyJ[\w-]+\.[\w-]+\.[\w-]+|(?:bearer|basic)\s+[\w.+/=-]+'
    r'|(?:api[_-]?key|token|password|secret)\s*[:=]\s*[^\s;,]+'
    r'|://[^/\s]+@|-----BEGIN [\w ]*PRIVATE KEY-----[\s\S]*', re.I)
VERSION = r'\d+\.\d+\.\d+(?:[-+][\w.-]+)?'


def mask_secret_text(text):
    return SECRET.sub('[REDACTED]', text)


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate JSON key')
    return result


def invalid_number(_):
    raise ValueError('invalid JSON number')


def _finite(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError('number out of range')
    return number


def parse_json(data):
    return json.loads(data, object_pairs_hook=unique_object, parse_constant=invalid_number,
                      parse_float=_finite)


def _load(path):
    config = parse_json(Path(path).read_text(encoding='utf-8-sig'))
    if not isinstance(config, dict):
        raise ValueError('expected config object')
    sections = [key for key in ('mcpServers', 'servers') if key in config]
    if not sections:
        raise ValueError('missing server map')
    servers = {}
    for key in sections:
        group = config[key]
        if not isinstance(group, dict) or not all(isinstance(s, dict) for s in group.values()):
            raise ValueError('invalid server map')
        prefix = key + ':' if len(sections) > 1 else ''
        servers.update((prefix + name, value) for name, value in group.items())
    return config, servers


def _url_severity(url):
    try:
        parts = urlsplit(url) if isinstance(url, str) else None
        if parts and parts.scheme == 'http':
            host = parts.hostname or ''
            if host == 'localhost' or ipaddress.ip_address(host).is_loopback:
                return 'medium'
    except ValueError:
        pass
    return 'high'


def _floating(exe, spec):
    if exe == 'npx':
        return not re.fullmatch(r'(?:@[\w.-]+/)?[\w.-]+@' + VERSION, spec)
    return not re.fullmatch(r'[\w.-]+==\d+(?:\.\d+)*(?:[a-z]+\d+)?', spec)


def unpinned(command):
    text = command.replace('"', '').replace("'", '')
    for match in re.finditer(r'(?:^|[\s;&|/\\(])(npx|uvx)(?:\.cmd|\.exe)?(?=\s|$)', text, re.I):
        args = re.split(r'[;&|\n]', text[match.end():], maxsplit=1)[0].split()
        spec = next((a for a in args if not a.startswith('-')), '')
        if _floating(match[1].lower(), spec):
            return match[1].lower()
    return None


def blocked_url(text, hosts):
    if hosts is None:
        return False
    urls = re.findall(r'''\b[a-z][\w+.-]{0,31}://[^\s'"|;]+''', text, re.I)
    return any(validate_egress_url(url, hosts) for url in urls)


def blocked_command(command, hosts):
    # Some network clients accept a bare hostname without a URL scheme.
    if hosts == set() and re.search(r'\b(?:curl|wget|nc|ncat|ssh|scp|iwr|irm|invoke-webrequest|invoke-restmethod)\b',
                                    command, re.I):
        return True
    return blocked_url(command, hosts)


def audit_mcp_config(path, policy=None) -> list[dict]:
    _, servers = _load(path)
    hosts = (policy or {}).get('allowed_hosts')
    findings = []
    for name, server in servers.items():
        def flag(rule, message, severity='medium'):
            findings.append({'server': mask_secret_text(name), 'rule': rule,
                             'message': message, 'severity': severity})

        args = server.get('args', [])
        env = server.get('env', {})
        cmd = server.get('command', '')
        if not (isinstance(args, list) and all(isinstance(a, str) for a in args)
                and isinstance(env, dict) and isinstance(cmd, str)):
            raise ValueError('invalid server fields')
        exe = re.split(r'[/\\]', cmd.lower())[-1].removesuffix('.cmd').removesuffix('.exe')
        spec = next((a for a in args if not a.startswith('-')), '')
        command = ' '.join([cmd, *args])
        floating = None
        if exe in ('npx', 'uvx'):
            floating = exe if _floating(exe, spec) else None
        elif policy is not None:
            floating = unpinned(command)
        if floating == 'npx':
            flag('config.npx', 'Unpinned npx package')
        if floating == 'uvx':
            flag('config.uvx', 'Unpinned uvx package')
        serialized = json.dumps(server, ensure_ascii=False)
        if 'url' in server and (validate_egress_url(server['url'], hosts) or
                                urlsplit(server['url']).hostname == 'metadata.google.internal'):
            flag('config.url', 'Insecure or invalid remote endpoint', _url_severity(server['url']))
        elif blocked_command(command, hosts) or blocked_url(serialized, hosts):
            flag('url.policy', 'Host outside allowlist', 'high')
        if policy is not None:
            shell = inspect_shell_command(command) if cmd else None
            injection = inspect_tool_response([name, server])
            for reason in (shell, injection):
                if reason:
                    rule, message = reason.split(': ', 1)
                    severity = 'critical' if rule == 'response.egress' else 'high'
                    findings.append({'server': mask_secret_text(name), 'rule': rule,
                                     'message': message, 'severity': severity})
        if SECRET.search(name) or SECRET.search(serialized):
            flag('config.secret', 'Possible hardcoded credential [REDACTED]', 'high')
    return findings


def format_sarif(findings: list[dict], config_path: str = '') -> dict:
    levels = {'critical': 'error', 'high': 'error', 'medium': 'warning', 'low': 'note'}
    results = []
    rules = {}
    for finding in findings:
        path = finding.get('path', config_path)
        uri = quote(mask_secret_text(str(path).replace('\\', '/')), safe='/:')
        if re.match(r'^[A-Za-z]:/', uri):
            uri = 'file:///' + uri
        rule = mask_secret_text(finding['rule'])
        rules[rule] = {'id': rule}
        message = finding['message']
        if 'server' in finding:
            message = f"{finding['server']}: {message}"
        message = mask_secret_text(message)
        results.append({
            'ruleId': rule, 'level': levels[finding['severity']],
            'message': {'text': message},
            'locations': [{'physicalLocation': {'artifactLocation': {'uri': uri}}}],
        })
    driver = {'name': 'claude-code-mcp-shield', 'version': __version__, 'rules': list(rules.values())}
    return {'$schema': 'https://json.schemastore.org/sarif-2.1.0.json', 'version': '2.1.0',
            'runs': [{'tool': {'driver': driver}, 'results': results}]}


def _digest(value):
    canonical = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _snapshot(config, servers):
    return {'sha256': _digest(config), 'servers': {k: _digest(servers[k]) for k in sorted(servers)}}


def create_lock(path) -> dict:
    config, servers = _load(path)
    if any(SECRET.search(name) for name in servers):
        raise ValueError('config contains a credential-like server name')
    return _snapshot(config, servers)


def verify_lock(config_path, lock_path) -> dict:
    old = parse_json(Path(lock_path).read_text(encoding='utf-8-sig'))
    new = _snapshot(*_load(config_path))
    if not isinstance(old, dict) or not isinstance(old.get('servers'), dict) or 'sha256' not in old:
        raise ValueError('invalid lock')
    a, b = old['servers'], new['servers']
    changes = {'added': b.keys() - a.keys(), 'removed': a.keys() - b.keys(),
               'modified': {k for k in a.keys() & b.keys() if a[k] != b[k]}}
    report = {'drift': old != new}
    for kind, names in changes.items():
        report[kind] = [mask_secret_text(name) for name in sorted(names)]
    return report
