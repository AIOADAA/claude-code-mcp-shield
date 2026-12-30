# Contributing

Use Python 3.11 or later. Keep runtime imports in the standard library. Add
an inert regression fixture and a benign control for each policy change.
Never execute fixture commands or connect to fixture URLs. Use temporary
files for settings and MCP configuration tests.

```sh
python -m pip install build 'setuptools>=77.0.3'
python -B -m unittest discover -s tests -v
python -B -m claude_code_mcp_shield doctor
python -B -m claude_code_mcp_shield demo --markdown-summary
```

Describe changes to the hook contract, false positives and platform-specific
behavior in the pull request. Use [private reporting](SECURITY.md) for security issues.
