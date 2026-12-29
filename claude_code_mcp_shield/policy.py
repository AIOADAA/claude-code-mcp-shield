import os
import re

from .guards.egress import validate_egress_url
from .guards.files import inspect_file_path
from .guards.injection import inspect_tool_response
from .guards.shell import inspect_shell_command

INVALID = 'input.invalid: malformed or incomplete hook event'


def _urls(value, key='', depth=0):
    if depth > 40:
        return 'input.depth: nested arguments exceed limit'
    if isinstance(value, dict):
        for name, item in value.items():
            reason = _urls(item, name.lower(), depth + 1)
            if reason:
                return reason
    elif isinstance(value, list):
        for item in value:
            reason = _urls(item, key, depth + 1)
            if reason:
                return reason
    elif key.endswith(('url', 'urls', 'uri', 'endpoint')) or (
            isinstance(value, str) and re.match(r'\s*(?:[\w+.-]+://|data:|javascript:)', value, re.I)):
        return validate_egress_url(value)
    return None


def evaluate_pre(event, workspace=None):
    if not isinstance(event, dict):
        return INVALID
    tool, args, cwd = (event.get(k) for k in ('tool_name', 'tool_input', 'cwd'))
    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        return INVALID
    if cwd is not None and (not isinstance(cwd, str) or not cwd or '\0' in cwd):
        return INVALID
    name = tool.lower()
    if name in {'read', 'write', 'edit', 'multiedit', 'glob', 'grep'}:
        search = name in {'glob', 'grep'}
        if search:
            base = args.get('path', args.get('file_path', '.'))
        else:
            base = args.get('file_path', args.get('path'))
        root = workspace or cwd
        reason = inspect_file_path(base, root, cwd=cwd)
        if reason or not search:
            return reason
        pattern = args.get('pattern' if name == 'glob' else 'glob')
        if pattern is not None:
            if not isinstance(pattern, str):
                return INVALID
            if pattern.startswith(('\\\\', '//')):
                return 'file.remote: UNC and device paths are disabled'
            return inspect_file_path(os.path.join(base, pattern), root, cwd=cwd)
    if name in {'bash', 'shell', 'powershell'}:
        return inspect_shell_command(args.get('command'))
    if name == 'webfetch':
        return validate_egress_url(args.get('url'))
    if name.startswith('mcp__'):
        return _urls(args)
    return None


def evaluate_post(event):
    if not isinstance(event, dict) or 'tool_response' not in event:
        return INVALID
    return inspect_tool_response(event['tool_response'])
