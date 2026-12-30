import os
import re
from importlib import resources
from pathlib import Path

from .guards.egress import valid_host, validate_egress_url
from .guards.mcp_config import blocked_command, parse_json, unpinned
from .guards.files import inspect_file_path
from .guards.injection import inspect_tool_response
from .guards.shell import inspect_shell_command

INVALID = 'input.invalid: malformed or incomplete hook event'
SEVERITY = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4, 'none': 5}
PRESETS = {
    'strict-enterprise': 'Require package pins and deny outbound URLs by default.',
    'startup-balanced': 'Gate unsafe commands, injection and credentials; warn on missing pins.',
    'ci-readonly': 'Read-only hooks and a SARIF gate for CI.',
}


def load_preset(name):
    if name not in PRESETS:
        raise ValueError('unknown preset')
    resource = resources.files(__package__).joinpath('presets', name + '.json')
    return _validate(parse_json(resource.read_text(encoding='utf-8')))


def load_policy(path):
    return _validate(parse_json(Path(path).read_text(encoding='utf-8-sig')))


def _validate(policy):
    keys = {'allowed_hosts', 'extra_blocked_paths', 'allow_paths'}
    switches = {'read_only', 'block_unpinned', 'check_shell_egress'}
    if not isinstance(policy, dict) or policy.keys() - keys - switches - {'fail_on'}:
        raise ValueError('invalid policy keys')
    if any(type(policy[k]) is not bool for k in switches & policy.keys()):
        raise ValueError('expected boolean')
    if policy.get('fail_on', 'none') not in tuple(SEVERITY):
        raise ValueError('invalid threshold')
    for key in keys & policy.keys():
        items = policy[key]
        if not isinstance(items, list) or not all(
                isinstance(s, str) and s.strip() and s.isprintable() for s in items):
            raise ValueError('expected nonempty strings')
    if 'allowed_hosts' in policy:
        hosts = {host.lower() for host in policy['allowed_hosts']}
        if not all(valid_host(host) for host in hosts):
            raise ValueError('invalid DNS host')
        policy['allowed_hosts'] = hosts
    for key in ('allow_paths', 'extra_blocked_paths'):
        policy[key] = [p.replace('\\', '/') for p in policy.get(key, [])]
    for path in policy['allow_paths']:
        if (any(c in path for c in ':*?[]') or path.startswith('~') or
                any(part in ('', '.', '..') or part.endswith((' ', '.')) for part in path.split('/'))):
            raise ValueError('expected exact workspace-relative path')
    return policy


def _urls(value, hosts, key='', depth=0):
    if depth > 40:
        return 'input.depth: nested arguments exceed limit'
    if isinstance(value, dict):
        for name, item in value.items():
            reason = _urls(item, hosts, name.lower(), depth + 1)
            if reason:
                return reason
    elif isinstance(value, list):
        for item in value:
            reason = _urls(item, hosts, key, depth + 1)
            if reason:
                return reason
    elif key.endswith(('url', 'urls', 'uri', 'endpoint')) or (
            isinstance(value, str) and re.match(r'\s*(?:[\w+.-]+://|data:|javascript:)', value, re.I)):
        return validate_egress_url(value, hosts)
    return None


def evaluate_pre(event, workspace=None, policy=None):
    policy = policy or {}
    hosts = policy.get('allowed_hosts')
    if not isinstance(event, dict):
        return INVALID
    tool, args, cwd = (event.get(k) for k in ('tool_name', 'tool_input', 'cwd'))
    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        return INVALID
    if cwd is not None and (not isinstance(cwd, str) or not cwd or '\0' in cwd):
        return INVALID
    name = tool.lower()
    if policy.get('read_only') and name not in {'read', 'glob', 'grep'}:
        return 'policy.readonly: only Read, Glob and Grep are permitted'
    if name in {'read', 'write', 'edit', 'multiedit', 'glob', 'grep'}:
        if cwd is not None:
            cwd = cwd.replace('\\', '/')
        search = name in {'glob', 'grep'}
        if search:
            base = args.get('path', args.get('file_path', '.'))
        else:
            base = args.get('file_path', args.get('path'))
        root = workspace or cwd or (os.curdir if policy else None)
        reason = inspect_file_path(base, root, cwd=cwd, policy=policy)
        if reason or not search:
            return reason
        pattern = args.get('pattern' if name == 'glob' else 'glob')
        if pattern is not None:
            if not isinstance(pattern, str):
                return INVALID
            if pattern.startswith(('\\\\', '//')):
                return 'file.remote: UNC and device paths are disabled'
            return inspect_file_path(os.path.join(base, pattern), root, cwd=cwd, policy=policy)
    if name in {'bash', 'shell', 'powershell'}:
        command = args.get('command')
        reason = inspect_shell_command(command)
        if reason:
            return reason
        if policy.get('check_shell_egress') and blocked_command(command, hosts):
            return 'url.policy: host outside allowlist'
        if policy.get('block_unpinned') and unpinned(command):
            return 'policy.unpinned: package requires an exact version'
    if name == 'webfetch':
        return validate_egress_url(args.get('url'), hosts)
    if name.startswith('mcp__'):
        return _urls(args, hosts)
    return None


def evaluate_post(event):
    if not isinstance(event, dict) or 'tool_response' not in event:
        return INVALID
    return inspect_tool_response(event['tool_response'])
