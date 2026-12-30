"""Offline reports. Include finding metadata only, never raw configuration values."""
from collections import Counter
import html
import json
import re

from .guards.mcp_config import format_sarif, mask_secret_text
from .rules import RULES


HEAD = '''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>MCP security audit</title>
<style>
body{margin:0;background:#F4F1EA;color:#161616;font:16px/1.5 system-ui,sans-serif}
main{max-width:76rem;margin:4vw auto;padding:0 4vw;overflow-wrap:anywhere}
h1,h2{color:#1B4332;font-family:Georgia,serif;line-height:1.15}
h1{border-top:5px solid;padding-top:.5em;font-size:clamp(2rem,5vw,4rem);margin-bottom:0}
h2{margin-top:1.6em}table{background:#FBF9F4;border-collapse:collapse;width:100%;table-layout:fixed}
th,td{padding:.8em;text-align:left;border-bottom:1px solid #D6CFC2;vertical-align:top}
th{background:#1B4332;color:#FBF9F4;font-size:.9rem}
tr{break-inside:avoid}strong{color:#1B4332}.fail,.critical,.high{color:#B91C1C}.medium{color:#92400E}
td:first-child{font-weight:bold}#summary td{font:2rem Georgia,serif}
@media(max-width:700px){#details thead{display:none}#details tr,#details td{display:block}
#details tr{border-top:2px solid #1B4332}#details td:before{content:attr(data-label) ': ';font-weight:bold}
th,td{padding:.5em}th{font-size:.8rem}}
@media print{body{background:white;font-size:10pt}th{color:#161616;background:white}main{padding:0}}
</style></head><body><main><h1>MCP security audit</h1>'''


def _escape(value):
    return html.escape(mask_secret_text(str(value)), quote=True)


def _markdown(value):
    text = ' '.join(_escape(value).splitlines())
    return re.sub(r'([\\`*_{}\[\]()|!~@])', lambda m: f'&#{ord(m[1])};', text)


def render(fmt, paths, findings, profile, threshold, failed):
    if fmt == 'sarif':
        return json.dumps(format_sarif(findings), indent=2) + '\n'
    counts = Counter(f['severity'] for f in findings)
    levels = ('Critical', 'High', 'Medium', 'Low')
    totals = [counts[level.lower()] for level in levels]
    columns = ('Severity', 'File', 'Server', 'Rule', 'Finding', 'Remediation')
    rows = [(f['severity'], f['path'], f['server'], f['rule'], f['message'],
             RULES[f['rule']].remediation) for f in findings]
    status = 'Failed' if failed else 'Report only' if threshold == 'none' else 'Passed'
    scope = f'{profile} / Fail on: {threshold} / {len(paths)} files / {len(rows)} findings'
    if fmt == 'markdown':
        def line(cells):
            return '| ' + ' | '.join(map(_markdown, cells)) + ' |'

        lines = ['## MCP security audit', '', f'**{_markdown(status)}** / {_markdown(scope)}', '',
                 line(levels), line(['---'] * len(levels)), line(totals), '',
                 line(columns), line(['---'] * len(columns)), *map(line, rows)]
        return '\n'.join(lines) + '\n'

    def table(name, headers, records):
        head = ''.join(f'<th scope="col">{_escape(label)}</th>' for label in headers)
        parts = [f'<table id="{_escape(name)}"><thead><tr>{head}</tr></thead><tbody>']
        for record in records:
            parts.append('<tr>')
            for label, value in zip(headers, record, strict=True):
                style = label.lower() if name == 'summary' else value if label == 'Severity' else ''
                parts.append(f'<td data-label="{_escape(label)}" class="{_escape(style)}">{_escape(value)}</td>')
            parts.append('</tr>')
        return ''.join(parts) + '</tbody></table>'

    result = 'fail' if failed else 'pass'
    files = ''.join(f'<li>{_escape(path)}</li>' for path in paths)
    return (HEAD + f'<p><strong class="{_escape(result)}">{_escape(status)}</strong> / {_escape(scope)}</p>'
            + '<h2>Severity</h2>' + table('summary', levels, [totals])
            + '<h2>Findings</h2>' + (table('details', columns, rows) if rows else '<p>No findings.</p>')
            + f'<h2>Files reviewed</h2><ul>{files}</ul></main></body></html>\n')
