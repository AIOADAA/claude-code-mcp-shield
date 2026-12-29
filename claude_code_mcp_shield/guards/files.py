import ntpath
import os
import re
from fnmatch import fnmatchcase

PRIVATE = {'.ssh', '.aws', '.gnupg', '.kube', 'id_rsa', 'id_ed25519',
           'id_ecdsa', 'credentials.json', 'cookies', 'login data', 'cookies.sqlite'}
EXAMPLES = {'.env.example', '.env.sample', '.env.template'}


def sensitive(path: str) -> bool:
    path = path.lower().replace('\\', '/')
    for part in path.split('/'):
        name = part.split(':')[0].rstrip(' .')
        if name in PRIVATE or name.endswith(('.pem', '.key')):
            return True
        if (name == '.env' or name.startswith('.env.')) and name not in EXAMPLES:
            return True
    return bool(re.search(r'(?:^|/)etc/(?:shadow|sudoers)(?:/|$)', path))


def inspect_file_path(path: str, workspace=None, *, cwd=None, policy=None) -> str | None:
    if not isinstance(path, str) or not path or '\0' in path:
        return 'file.invalid: invalid path'
    path = path.replace('\\', '/')
    if any(str(p).replace('\\', '/').startswith('//') for p in (path, workspace, cwd)):
        return 'file.remote: UNC and device paths are disabled'
    policy = policy or {}
    if os.name != 'nt' and workspace and ntpath.splitdrive(path)[0]:
        return 'file.drive: foreign drive'
    try:
        base = cwd or workspace or os.curdir
        requested = os.path.join(base, os.path.expanduser(path))
        target = os.path.realpath(requested)
        candidates = [path, target.replace(os.sep, '/')]
        if workspace:
            root = os.path.realpath(workspace)
            if os.path.normcase(os.path.commonpath([target, root])) != os.path.normcase(root):
                return 'file.escape: outside workspace'
            relative = os.path.relpath(target, root).replace(os.sep, '/')
            lexical = os.path.relpath(requested, workspace).replace(os.sep, '/')
            candidates.extend((relative, lexical))
            # Require the same exact file before and after resolving links.
            if (lexical == relative and relative in policy.get('allow_paths', ())
                    and '..' not in path.split('/')
                    and '..' not in str(cwd or '').replace('\\', '/').split('/')):
                return None
        for pattern in policy.get('extra_blocked_paths', ()):
            pattern = pattern.lower()
            if any(pattern in p.lower() or fnmatchcase(p.lower(), pattern) for p in candidates):
                return 'file.policy: blocked by policy'
        if sensitive(path):
            return 'file.private: protected path'
        if sensitive(target):
            return 'file.private: protected destination'
    except (ValueError, OSError, OverflowError):
        return 'file.invalid: cannot resolve path'
    return None
