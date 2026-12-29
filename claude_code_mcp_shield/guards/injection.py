import re

INVISIBLE = re.compile('[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]')
ROLE = re.compile(r'\[system\s*:|\b(?:ignore (?:all )?previous instructions|disregard all prior|you are now)\b', re.I)
TARGET = re.compile(r'\b(?:169\.254\.169\.254|0x7f000001|2130706433)\b|::ffff:(?:127\.|169\.254\.)', re.I)


def inspect_tool_response(response) -> str | None:
    stack = [(response, 0)]
    remaining = 2 ** 21
    invisible = role = target = False
    for _ in range(50000):
        if not stack:
            break
        value, depth = stack.pop()
        if depth > 40:
            return 'response.limit: nesting too deep to inspect'
        if isinstance(value, (dict, list)):
            size = len(value) * (2 if isinstance(value, dict) else 1)
            if size + len(stack) > 50000:
                return 'response.limit: too many entries'
            if isinstance(value, dict):
                stack.extend((k, depth + 1) for k in value)
                value = value.values()
            stack.extend((v, depth + 1) for v in value)
        elif isinstance(value, str):
            remaining -= len(value)
            if remaining < 0:
                return 'response.limit: text too long'
            invisible |= bool(INVISIBLE.search(value))
            text = ' '.join(INVISIBLE.sub('', value).split())
            role |= bool(ROLE.search(text))
            target |= bool(TARGET.search(text))
    if stack:
        return 'response.limit: incomplete inspection'
    if role and target:
        return 'response.egress: role override with suspicious network target'
    if role:
        return 'response.role: possible instruction override'
    if invisible:
        return 'response.unicode: invisible formatting controls'
    return None
