# Reporting a security issue

Use the repository's **Security → Report a vulnerability** option if available.
Otherwise open a public issue asking for a private contact channel. Keep details
private until the maintainer replies. Include the version, OS, Python version,
expected outcome and a minimal synthetic JSON event. Remove personal paths,
server names, credentials and real tool output. Only the latest 1.x release
receives fixes.

Treat project settings, Python imports, executable paths, backups and lockfiles
as trusted inputs. Review changes before enabling hooks in a checkout. A local
writer can replace both a configuration and its digest. Keep a reviewed copy
of the lock in protected storage. Restrict filesystem access and network access
separately. A post-hook warning arrives after the tool has run.
