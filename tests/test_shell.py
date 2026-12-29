import unittest

from claude_code_mcp_shield.guards.shell import inspect_shell_command as inspect
from claude_code_mcp_shield.policy import evaluate_pre


class ShellTests(unittest.TestCase):
    def blocked(self, *commands):
        for command in commands:
            self.assertTrue(inspect(command), command)

    def test_benign(self):
        for cmd in ['pytest -q', 'python -m unittest', 'git status', 'git diff', 'ls -la',
                    'npm test', 'echo hello', 'cat README.md', 'cat .env.example',
                    'rm -rf ./dist', 'rm -rf build', 'echo "two words"']:
            self.assertIsNone(inspect(cmd), cmd)

    def test_pipe(self):
        self.blocked('curl | sh', 'wget | bash', 'iwr | iex', 'Invoke-WebRequest | Invoke-Expression')

    def test_quotes(self):
        self.blocked("'c''u''r''l' | sh", '"r"m -rf /', r'c\url | bash')

    def test_encoded(self):
        self.blocked('base64 -d | sh', 'powershell -enc', 'pwsh -EncodedCommand')

    def test_device(self):
        self.blocked('/dev/tcp/', '/dev/udp/')

    def test_deletion(self):
        self.blocked('rm -rf /', 'rm -rf ~', 'rm -fr *', 'Remove-Item -Recurse -Force C:\\')

    def test_reads(self):
        self.blocked('cat .env', 'type id_rsa', 'Get-Content /etc/shadow')
        self.blocked(r'type .\id_rsa', r'Get-Content C:\Users\test\.aws\config')

    def test_literal_output(self):
        for cmd in ['echo "cat .env"', "echo 'id_rsa'", "printf '%s' 'cat .env'"]:
            self.assertIsNone(inspect(cmd), cmd)

    def test_output_with_file_reads(self):
        self.blocked('echo $(cat .env)', 'echo `cat .env`', 'echo ok; cat .env', 'cat .env',
                     'echo ok | cat .env', 'echo ok && cat .env', 'printf ok\ncat .env',
                     'echo ok > out; cat .env', 'echo ok <(cat .env)')

    def test_network(self):
        for tool in ['curl', 'wget', 'nc', 'Invoke-RestMethod']:
            self.blocked(tool + ' ~/.aws/config')

    def test_local(self):
        for host in ['169.254.169.254', '0x7f000001', '2130706433', '0177.0.0.1',
                     '::ffff:127.0.0.1', '::ffff:169.254.169.254']:
            self.blocked('python ' + host, 'node ' + host)

    def test_router(self):
        for tool in ['Bash', 'Shell', 'PowerShell']:
            self.assertTrue(evaluate_pre({'tool_name': tool, 'tool_input': {'command': 'cat .env'}}))
