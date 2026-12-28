"""Offline checks for Frida startup and error reporting."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "DynamicCodeAnalysis"))

from explore_preinstalled_apps import FridaSession
from frida_server import ensure_frida_server
from runtime_paths import ADB


def result(code: int, output: str = "", error: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess([], code, output, error)


class FridaServerTests(unittest.TestCase):
    @patch("frida_server.subprocess.run")
    def test_running_server_is_reused(self, run):
        run.return_value = result(0, "1234\n")

        self.assertEqual(ensure_frida_server("serial"), "1234")
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0],
                         [str(ADB), "-s", "serial", "shell", "pidof", "frida-server"])

    @patch("frida_server.subprocess.run")
    def test_missing_server_is_started_and_rechecked(self, run):
        run.side_effect = [result(1), result(0), result(0, "5678\n")]

        self.assertEqual(ensure_frida_server("serial"), "5678")
        self.assertEqual(run.call_args_list[1].args[0],
                         [str(ADB), "-s", "serial", "shell", "su", "-c",
                          "/data/local/tmp/frida-server >/dev/null 2>&1 &"])

    @patch("frida_server.subprocess.run")
    def test_start_failure_is_reported(self, run):
        run.side_effect = [result(1), result(1, error="su denied")]

        with self.assertRaisesRegex(RuntimeError, "su denied"):
            ensure_frida_server("serial")

    def test_frida_spawn_error_is_reported_to_runner(self):
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / "frida.log"
            command = [sys.executable, "-c",
                       "print('Failed to spawn: need Gadget to attach on jailed Android')"]
            session = FridaSession(command, log, os.environ.copy())
            try:
                with self.assertRaisesRegex(RuntimeError, "need Gadget to attach"):
                    session.wait_ready()
            finally:
                session.close()


if __name__ == "__main__":
    unittest.main()
