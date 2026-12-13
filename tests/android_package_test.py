import base64
import json
import secrets
import subprocess
import unittest


class AndroidPackageTest(unittest.TestCase):
    def test_config_pipe(self):
        path = subprocess.check_output(["adb", "shell", "pm", "path", "io.flowtunnel"], text=True)
        binary = path.strip().removeprefix("package:").rsplit("/", 1)[0] + "/lib/"
        info = subprocess.check_output(["adb", "shell", "dumpsys", "package", "io.flowtunnel"], text=True)
        binary += "arm64" if "primaryCpuAbi=arm64-v8a" in info else "x86_64"
        cmd = ["adb", "shell", "-T", binary + "/libflowtunnel.so", "check", "-"]
        key = base64.b64encode(secrets.token_bytes(32)).decode()
        data = f"mode='client'\nendpoint='192.0.2.1:31828'\nkey='{key}'\nvirtual_ip='10.202.0.1'\n".encode()
        result = subprocess.run(cmd, input=data + b"\0", capture_output=True, timeout=10, check=True)
        self.assertEqual(json.loads(result.stdout), {
            "mode": "client", "port": 31828, "virtual_ip": "10.202.0.1", "lan_interfaces": 0,
        })
        incomplete = subprocess.run(cmd, input=data, capture_output=True, timeout=10)
        self.assertNotEqual(incomplete.returncode, 0)
        self.assertIn(b"incomplete configuration", incomplete.stderr)


if __name__ == "__main__":
    unittest.main()
