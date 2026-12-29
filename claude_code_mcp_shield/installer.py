import json
import os
from pathlib import Path
import re
import shlex
import sys
from tempfile import NamedTemporaryFile

from .guards.mcp_config import parse_json

EVENTS = {'PreToolUse': 'hook-pre', 'PostToolUse': 'hook-post'}


def atomic_write(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(data)
            stream.close()
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def _command(action):
    exe = sys.executable
    if os.name == 'nt':
        exe = exe.replace('\\', '/')
        if any(c in exe for c in '$`%'):
            raise ValueError('unsafe interpreter path for a shell command')
        exe = '"' + exe + '"'
    else:
        exe = shlex.quote(exe)
    return f'{exe} -m claude_code_mcp_shield {action}'


def _ours(entry, action):
    if not isinstance(entry, dict) or entry.get('type') != 'command':
        return False
    command = entry.get('command')
    if command == _command(action):
        return True
    if not isinstance(command, str) or re.search(r'[\r\n;&|`$<>()]', command):
        return False
    match = re.fullmatch(
        r'''("[^"]+"|'[^']+'|[^\s'"]+)[ \t]+-m[ \t]+claude_code_mcp_shield[ \t]+''' + action,
        command.strip(' \t'))
    if not match:
        return False
    exe = match[1]
    if exe.startswith(('"', "'")):
        exe = exe[1:-1]
    name = exe.replace('\\', '/').split('/')[-1]
    return bool(re.fullmatch(r'python(?:3?(?:\.exe)?|3\.1[0-4])', name))


def update_settings(scope='project', settings_path=None, dry_run=False, *, remove=False):
    base = Path.home() if scope == 'user' else Path.cwd()
    path = Path(settings_path) if settings_path else base / '.claude' / 'settings.json'
    if path.is_symlink():
        raise ValueError('refusing symlink settings')
    raw = path.read_bytes() if path.exists() else None
    data = parse_json(raw.decode('utf-8-sig')) if raw is not None else {}
    if not isinstance(data, dict) or not isinstance(data.get('hooks', {}), dict):
        raise ValueError('invalid settings')
    hooks = data.setdefault('hooks', {})
    changed = False
    for event, action in EVENTS.items():
        groups = hooks.get(event, [])
        if not isinstance(groups, list):
            raise ValueError('invalid event')
        found = False
        for group in groups.copy():
            if not isinstance(group, dict) or not isinstance(group.get('hooks'), list):
                raise ValueError('invalid hook group')
            if group.get('matcher') != '*':
                continue
            entries = group['hooks']
            kept = [e for e in entries if not _ours(e, action)]
            if len(kept) != len(entries):
                found = True
                if remove:
                    changed = True
                    if kept:
                        group['hooks'] = kept
                    else:
                        groups.remove(group)
        if remove and found and not groups:
            hooks.pop(event)
        elif not remove and not found:
            entry = {'type': 'command', 'command': _command(action)}
            hooks.setdefault(event, []).append({'matcher': '*', 'hooks': [entry]})
            changed = True
    if changed and not dry_run:
        if not hooks:
            data.pop('hooks')
        output = (json.dumps(data, indent=2, allow_nan=False) + '\n').encode()
        if raw is not None:
            atomic_write(path.with_name(path.name + '.bak'), raw)
        atomic_write(path, output)
    return changed
