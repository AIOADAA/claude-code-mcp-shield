"""Static checks only. Never invoke an interpreter or expand shell variables."""
import re

from .files import sensitive

DOWNLOAD = re.compile(r'\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|base64)\b')
EXEC = re.compile(r'\s*(?:sudo\s+)?(?:[\w./-]*/)?(?:sh|bash|zsh|dash|ksh|iex|invoke-expression|pwsh|powershell)\b')
NETWORK = re.compile(r'\b(?:curl|wget|nc|ncat|iwr|irm|invoke-restmethod|invoke-webrequest|python[\d.]*|node)\b')
LOCAL = re.compile(r'\b(?:169\.254\.169\.254|127(?:\.\d+){1,3}|localhost|0x7f000001|2130706433|0177\.0\.0\.1)\b|::(?:1\b|ffff:(?:127\.|169\.254\.|7f00:))')
READ = re.compile(r'\b(?:cat|type|get-content)\b')
LITERAL_OUTPUT = re.compile(r'[ \t]*(?:echo|printf)[ \t]+[^;&|`$<>()\r\n]*')
WIPE = re.compile(r'\b(rm|remove-item)(?:\.exe)?\s+(.+)')
ROOT = re.compile(r'(?:/+|~/*|(?:\./)?\*|[a-z]:[/\\]+)(?:\*)?')
ENCODED = re.compile(r'\s-(?:e|enc|encodedcommand)\b')
POWERSHELL = re.compile(r'\b(?:powershell|pwsh)(?:\.exe)?\b')


def _private_argument(text):
    return (any(sensitive(p) for p in re.split(r'[\s;|&=<>()@,]+', text))
            or re.search(r'[/\\]login data\b', text))


def inspect_shell_command(command: str) -> str | None:
    if not isinstance(command, str) or not command.strip() or '\0' in command:
        return 'shell.invalid: invalid command'
    text = command.lower().replace('\\\n', '').translate(str.maketrans('', '', "'\"`"))
    original = text
    text = re.sub(r'(?<!:)\\(?=[a-z])', '', text)
    if '/dev/tcp/' in text or '/dev/udp/' in text:
        return 'shell.redirect: network device redirect'
    network = NETWORK.search(text)
    if network and LOCAL.search(text):
        return 'shell.local: suspicious network destination'
    if (network or READ.search(text)) and not LITERAL_OUTPUT.fullmatch(command):
        if _private_argument(text) or (original != text and _private_argument(original)):
            return 'shell.private: protected file access'
    for chain in re.split(r'[;\n&]|\|\|', text):
        download = False
        for part in chain.split('|'):
            shell = POWERSHELL.search(part)
            if shell and ENCODED.search(part, shell.end()):
                return 'shell.encoded: encoded shell execution'
            if download and EXEC.match(part):
                return 'shell.pipe: downloaded or decoded content sent to a shell'
            download |= bool(DOWNLOAD.search(part))
            match = WIPE.search(part)
            if match:
                args = match[2].split()
                flags = [a for a in args if a.startswith('-')]
                recurse = any(a in ('--recursive', '-recurse') or re.fullmatch('-[a-z]*r[a-z]*', a) for a in flags)
                if recurse and any(ROOT.fullmatch(a) for a in args):
                    return 'shell.wipe: broad recursive deletion'
    return None
