"""Build from the sdist and test the installed wheel offline."""
from email.parser import BytesParser
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile


def main():
    os.environ['PIP_NO_INDEX'] = '1'
    subprocess.run([sys.executable, '-m', 'build', '--no-isolation'], check=True)
    wheel, = Path('dist').resolve().glob('*.whl')
    with ZipFile(wheel) as archive:
        name, = (n for n in archive.namelist() if n.endswith('.dist-info/METADATA'))
        metadata = BytesParser().parsebytes(archive.read(name))
    if 'Requires-Dist' in metadata:
        raise SystemExit('Unexpected runtime dependency')
    if os.getenv('GITHUB_REF_TYPE') == 'tag' and os.environ['GITHUB_REF_NAME'] != 'v' + metadata['Version']:
        raise SystemExit('Tag and wheel version differ')
    with TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, '-m', 'venv', tmp], check=True)
        python = Path(tmp, 'Scripts/python.exe' if os.name == 'nt' else 'bin/python')
        subprocess.run([python, '-m', 'pip', 'install', '--no-index', '--no-deps', wheel],
                       cwd=tmp, check=True)
        subprocess.run([python, '-I', '-m', 'claude_code_mcp_shield', 'doctor'], cwd=tmp, check=True)


if __name__ == '__main__':
    main()
