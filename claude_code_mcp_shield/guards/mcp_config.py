import hashlib
import ipaddress
import json
import math
import re
from pathlib import Path
from urllib.parse import quote, urlsplit

from .. import __version__
from .egress import validate_egress_url

SECRET = re.compile(r'(?:sk-|ghp_|github_pat_|AIza|AKIA)[\w-]+')
VERSION = r'\d+\.\d+\.\d+(?:[-+][\w.-]+)?'


def _mask_secret_text(text):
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


def audit_mcp_config(path) -> list[dict]:
    _, servers = _load(path)
    findings = []
    for name, server in servers.items():
        def flag(rule, message, severity='medium'):
            findings.append({'server': _mask_secret_text(name), 'rule': rule,
                             'message': message, 'severity': severity})

        args = server.get('args', [])
        env = server.get('env', {})
        cmd = server.get('command', '')
        if not (isinstance(args, list) and all(isinstance(a, str) for a in args)
                and isinstance(env, dict) and isinstance(cmd, str)):
            raise ValueError('invalid server fields')
        exe = re.split(r'[/\\]', cmd.lower())[-1].removesuffix('.cmd').removesuffix('.exe')
        spec = next((a for a in args if not a.startswith('-')), '')
        if exe == 'npx' and not re.fullmatch(r'(?:@[\w.-]+/)?[\w.-]+@' + VERSION, spec):
            flag('config.npx', 'Unpinned npx package')
        if exe == 'uvx' and not re.fullmatch(r'[\w.-]+==\d+(?:\.\d+)*(?:[a-z]+\d+)?', spec):
            flag('config.uvx', 'Unpinned uvx package')
        if 'url' in server and (validate_egress_url(server['url']) or
                                urlsplit(server['url']).hostname == 'metadata.google.internal'):
            flag('config.url', 'Insecure or invalid remote endpoint', _url_severity(server['url']))
        if SECRET.search(name) or SECRET.search(json.dumps(server, ensure_ascii=False)):
            flag('config.secret', 'Possible hardcoded credential [REDACTED]', 'high')
    return findings


def format_sarif(findings: list[dict], config_path: str) -> dict:
    levels = {'high': 'error', 'medium': 'warning', 'low': 'note'}
    uri = quote(_mask_secret_text(str(config_path).replace('\\', '/')), safe='/:')
    if re.match(r'^[A-Za-z]:/', uri):
        uri = 'file:///' + uri
    results = []
    rules = {}
    for finding in findings:
        rule = _mask_secret_text(finding['rule'])
        rules[rule] = {'id': rule}
        message = finding['message']
        if 'server' in finding:
            message = f"{finding['server']}: {message}"
        message = _mask_secret_text(message)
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
        report[kind] = [_mask_secret_text(name) for name in sorted(names)]
    return report
