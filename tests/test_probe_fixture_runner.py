"""Credential-free tests of shared policy and bounded local process handling."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import probe_fixture_runner as runner

ALLOWED = {"synthetic-read", "lean"}
DENIED = {"synthetic-read"}
NOO = {"noosphere_context", "noosphere_read", "noosphere_write"}
TOKEN = "synthetic-public-sentinel"

def tools(names):
    return [{"name": n, "description": "fixture", "inputSchema": {"type": "object"},
             "annotations": {}} for n in sorted(names)]

def report(names, extra=(), refuse=None):
    return {"ok": True, "steps": [{"name": n, "status": "error" if n == refuse else "ok"}
                                 for n in runner.BASE_STEPS+extra],
            "catalog": {"tools": {"tools": tools(names)}}}

class SharedRunnerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="probe-runner-test-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.ca = self.root / "fixture-ca.pem"
        self.ca.write_text("not used; report mocked", encoding="ascii")
        self.binary = Path(sys.executable).resolve()
        self.pin = hashlib.sha256(self.binary.read_bytes()).hexdigest()

    def invoke(self, expected, reply=None, extra=(), code=0, **overrides):
        args = dict(executable=self.binary, executable_sha256=self.pin, fixture_root=self.root,
                    fixture_ca=self.ca, resource="https://127.0.0.1:49153/mcp",
                    synthetic_bearer=TOKEN, expected_tools=expected, extra_steps=extra)
        args.update(overrides)
        def fake(argv, env, work, seconds):
            self.work = work
            self.assertNotIn(TOKEN, argv)
            self.assertNotIn(TOKEN, env.values())
            self.assertEqual(env["MCP_PROBE_ALLOWED_HOSTS"], "127.0.0.1")
            self.assertEqual(set(json.loads((work/"token.json").read_text())), {"access_token"})
            contract = work/"contract.json"
            if "catalog.contract" in extra:
                self.assertEqual(json.loads(contract.read_text())["required_tools"], sorted(expected))
            else:
                self.assertFalse(contract.exists())
            return code, json.dumps(reply).encode()
        try:
            with patch.object(runner, "_run", side_effect=fake if reply is not None else AssertionError("unexpected spawn")):
                return runner.run_fixture_probe(**args)
        finally:
            if hasattr(self, "work"):
                self.assertFalse(self.work.exists())

    def test_separate_rosters_and_denial(self):
        self.assertEqual(self.invoke(ALLOWED, report(ALLOWED))["tool_count"],2)
        self.assertEqual(self.invoke(DENIED, report(DENIED))["tool_count"],1)
        with self.assertRaisesRegex(runner.ProbeFailure,"^catalogue_mismatch$"):
            self.invoke(DENIED,report(ALLOWED))
        with self.assertRaisesRegex(runner.ProbeFailure,"^step_refused: tools.list$"):
            self.invoke(DENIED,report(DENIED,refuse="tools.list"),code=1)

    def test_noosphere_exact_descriptors_and_auth(self):
        x=runner.EXTRA_STEPS
        self.assertEqual(self.invoke(NOO,report(NOO,x),x,expected_descriptors=tools(NOO))["tool_count"],3)
        with self.assertRaisesRegex(runner.ProbeFailure,"^step_refused: auth.prm$"):
            self.invoke(NOO,report(NOO),x)
        q=tools(NOO);q[0]["inputSchema"]={"type":"integer"}
        with self.assertRaisesRegex(runner.ProbeFailure,"^descriptor_mismatch$"):
            self.invoke(NOO,report(NOO,x),x,expected_descriptors=q)

    def test_wrong_pin_or_endpoint_cannot_spawn(self):
        for url in ("https://example.invalid:49153/mcp","https://127.0.0.1:65536/mcp",
                    "https://127.0.0.1:49153/mcp?x=1","http://127.0.0.1:49153/mcp"):
            with self.assertRaisesRegex(runner.ProbeFailure,"^fixture_endpoint$"):
                self.invoke(NOO,resource=url)
        with self.assertRaisesRegex(runner.ProbeFailure,"^executable_identity$"):
            self.invoke(NOO,executable_sha256="0"*64)

    def test_native_local_exit_and_pipe_overflow(self):
        env={k:v for k,v in os.environ.items() if k=="SystemRoot"}
        args=[str(self.binary),"-I","-B","-c","raise SystemExit(9)"]
        code, payload=runner._run(args,env,self.root,4)
        self.assertEqual((code,payload),(9,b""))
        with self.assertRaisesRegex(runner.ProbeFailure,"^report_invalid$"):
            runner._evaluate(code,payload,NOO,(),None)
        args[-1]="import sys;sys.stderr.write('x'*100000)"
        with self.assertRaisesRegex(runner.ProbeFailure,"^child_transport$"):
            runner._run(args,env,self.root,4)

if __name__=="__main__":
    unittest.main(verbosity=2)
