import re
from urllib.parse import urlsplit

LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def valid_host(host: str) -> bool:
    labels = host.split('.')
    return (host.isascii() and len(host) <= 253 and len(labels) >= 2
            and labels[-1] not in {'localhost', 'local'}
            and not re.fullmatch(r'(?:[0-9]+|0x[0-9a-f]*)', labels[-1])
            and all(LABEL.fullmatch(label) for label in labels))


def validate_egress_url(url: str, allowed_hosts: set[str] | None = None) -> str | None:
    if not isinstance(url, str) or '\\' in url or any(
            c.isspace() or not c.isprintable() for c in url):
        return 'url.invalid: unsafe characters'
    try:
        parts = urlsplit(url)
        if parts.scheme != 'https':
            return 'url.scheme: HTTPS required'
        if not parts.netloc.isascii() or '@' in parts.netloc or '[' in parts.netloc:
            return 'url.authority: invalid authority'
        if parts.netloc.endswith(':') or parts.port == 0:
            return 'url.port: invalid port'
        host = parts.hostname or ''
    except ValueError:
        return 'url.invalid: malformed URL'
    if not valid_host(host):
        return 'url.host: expected a public DNS name, no IP literals'
    if allowed_hosts is not None and host not in allowed_hosts:
        return 'url.policy: host outside allowlist'
    return None
