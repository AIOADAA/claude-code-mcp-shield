"""Isolated entry point for the composite Action. Never import from the workspace."""
import sys

if sys.version_info < (3, 10):
    print('shield: Python 3.10+ required', file=sys.stderr)
    sys.exit(2)

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path, PureWindowsPath
import stat

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from claude_code_mcp_shield.cli import SEVERITY, main
from claude_code_mcp_shield.installer import atomic_write


def checked_path(root, raw):
    path = Path(raw)
    windows = PureWindowsPath(raw)
    if (not path.parts or path.anchor or windows.anchor or '..' in windows.parts or ':' in raw
            or any(p.endswith((' ', '.')) for p in windows.parts)):
        raise ValueError
    current = root
    for part in path.parts:
        if os.name == 'nt':
            reserved = os.path.isreserved(part) if hasattr(os.path, 'isreserved') else Path(part).is_reserved()
            if reserved:
                raise ValueError
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            break
        if (stat.S_ISLNK(info.st_mode) or
                getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError
    target = (root / path).resolve()
    if root not in target.parents or (target.exists() and not target.is_file()):
        raise ValueError
    return path


def run(config, fmt, threshold, output):
    if fmt not in ('text', 'json', 'sarif') or threshold not in SEVERITY:
        raise ValueError
    root = Path(os.environ.get('GITHUB_WORKSPACE') or os.getcwd()).resolve(strict=True)
    os.chdir(root)
    source = checked_path(root, config)
    dest = checked_path(root, output) if output else None
    if not source.is_file() or (dest and dest.exists() and dest.samefile(source)):
        raise ValueError
    with redirect_stdout(StringIO()) as report, redirect_stderr(StringIO()):
        code = main(['audit-config', '--format', fmt, '--fail-on', threshold, '--', str(source)])
    if code not in (0, 1):
        raise ValueError
    if dest:
        atomic_write(dest, report.getvalue().encode('utf-8'))
    else:
        sys.stdout.write(report.getvalue())
    return code


if __name__ == '__main__':
    try:
        sys.exit(run(*sys.argv[1:]))
    except (ValueError, TypeError, OSError, RuntimeError, OverflowError):
        print('shield: invalid action input or configuration', file=sys.stderr)
        sys.exit(2)
