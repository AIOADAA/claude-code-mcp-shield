import hashlib
import json
import math
import re
from pathlib import Path

from .egress import validate_egress_url

SECRET = re.compile(r'(?:sk-|ghp_|AIza|AKIA)[\w-]+')
VERSION = r'\d+\.\d+\.\d+(?:[-+][\w.-]+)?'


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
    servers = config.get('mcpServers') if isinstance(config, dict) else None
    if not isinstance(servers, dict) or not all(isinstance(s, dict) for s in servers.values()):
        raise ValueError('expected mcpServers map')
    return config, servers


def audit_mcp_config(path) -> list[dict]:
    _, servers = _load(path)
    findings = []
    for name, server in servers.items():
        def flag(rule, message):
            findings.append({'server': name, 'rule': rule, 'message': message})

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
        if 'url' in server and validate_egress_url(server['url']):
            flag('config.url', 'Insecure or invalid remote endpoint')
        if any(isinstance(v, str) and SECRET.search(v) for v in env.values()):
            flag('config.secret', 'Possible hardcoded credential [redacted]')
    return findings


def _digest(value):
    canonical = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def create_lock(path) -> dict:
    config, servers = _load(path)
    return {'sha256': _digest(config), 'servers': {k: _digest(servers[k]) for k in sorted(servers)}}


def verify_lock(config_path, lock_path) -> dict:
    old = parse_json(Path(lock_path).read_text(encoding='utf-8-sig'))
    new = create_lock(config_path)
    if not isinstance(old, dict) or not isinstance(old.get('servers'), dict) or 'sha256' not in old:
        raise ValueError('invalid lock')
    a, b = old['servers'], new['servers']
    return {'drift': old != new, 'added': sorted(b.keys() - a.keys()),
            'removed': sorted(a.keys() - b.keys()),
            'modified': sorted(k for k in a.keys() & b.keys() if a[k] != b[k])}
