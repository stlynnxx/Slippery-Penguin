from __future__ import annotations

import ast
import asyncio
import signal
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch


class FakeProcess:
    def __init__(self, pid=98765):
        self.pid = pid
        self.returncode = None
        self.waited = False

    async def communicate(self):
        raise TimeoutError

    async def wait(self):
        self.waited = True
        return self.returncode


class StringsScanTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        # Load only strings_scan to avoid running the scanner
        # at import time.
        source = Path(__file__).resolve().parents[1] / "slipperypenguin.py"
        module = ast.parse(source.read_text(encoding="utf-8"))

        function = next(
            node for node in module.body
            if isinstance(node, ast.AsyncFunctionDef)
            and node.name == "strings_scan"
        )

        cls.namespace = {
            "asyncio": asyncio,
            "signal": signal,
            "os": Mock(),
            "timeout_var": 1,
            "timeout_append": {},
            "append": AsyncMock(),
        }

        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]),
                str(source),
                "exec",
            ),
            cls.namespace,
        )

        cls.strings_scan = staticmethod(cls.namespace["strings_scan"])

    async def test_timeout_signals_only_the_isolated_session(self):
        process = FakeProcess()

        async def spawn(*args, **kwargs):
            self.assertTrue(kwargs["start_new_session"])
            return process

        def signal_group(pid, sig):
            self.assertEqual(pid, process.pid)
            self.assertEqual(sig, signal.SIGKILL)
            process.returncode = -signal.SIGKILL

        killpg = self.namespace["os"].killpg
        killpg.side_effect = signal_group

        with patch(
            "asyncio.create_subprocess_exec",
            side_effect=spawn,
        ):
            await self.strings_scan("/fixture")

        killpg.assert_called_once_with(
            process.pid,
            signal.SIGKILL,
        )

        self.assertTrue(process.waited)
        self.assertEqual(process.returncode, -signal.SIGKILL)

        self.namespace["append"].assert_awaited_once_with(
            self.namespace["timeout_append"],
            "/fixture",
            "timeout",
        )


if __name__ == "__main__":
    unittest.main()