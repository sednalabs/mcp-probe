"""Synthetic-only test harness for mcp-probe 051f32b2; no service authority.

Callers own separately authenticated disposable fixtures and independently observed
catalogues. This module does not mint authority, probe production, or replace
service-specific OAuth, ACL, or binary/served descriptor tests.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import threading

PROBE_REV = "051f32b242953bb167a82484f26bfedf7df71775"
PIN = re.compile(r"[a-f0-9]{64}\Z")
LOCAL = re.compile(r"https://127[.]0[.]0[.]1:([1-9][0-9]{0,4})/mcp\Z")
MAX_REPORT = 4 * 1024 * 1024
MAX_DIAGNOSTIC = 64 * 1024
BASE_STEPS = ("connect", "tools.list", "tools.schema_compatibility")
EXTRA_STEPS = ("auth.prm", "auth.prm.fetch", "auth.oauth.fetch", "catalog.contract")
DESCRIPTOR_FIELDS = ("name", "description", "inputSchema", "annotations")


class ProbeFailure(Exception):
    """Only a fixed phase code and, optionally, a fixed step are safe to report."""

    def __init__(self, code, step=None):
        self.code = code
        self.step = step
        super().__init__(code if step is None else f"{code}: {step}")


def _regular(path):
    try:
        s = path.lstat()
        return (path.is_absolute() and stat.S_ISREG(s.st_mode)
                and not getattr(s, "st_file_attributes", 0) & 1024
                and path.resolve(strict=True) == path)
    except (OSError, RuntimeError):
        return False


def _pin(path, expected):
    if not isinstance(expected,str) or not PIN.fullmatch(expected) or not _regular(path):
        raise ProbeFailure("executable_identity")
    try:
        with path.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != expected:
                raise ProbeFailure("executable_identity")
    except OSError:
        raise ProbeFailure("executable_identity") from None


def _names(tools):
    if not isinstance(tools,list) or any(not isinstance(t,dict) or not isinstance(t.get("name"),str)
                                        or not t["name"] for t in tools):
        raise ProbeFailure("catalogue_shape")
    names = [t["name"] for t in tools]
    if len(set(names)) != len(names):
        raise ProbeFailure("catalogue_duplicate")
    return set(names)


def _core(tools):
    return {t["name"]: {k: t[k] for k in DESCRIPTOR_FIELDS if k in t} for t in tools}


def _unique_pairs(pairs):
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("duplicate JSON key")
    return d


def _evaluate(code, raw, expected, extra, descriptors):
    try:
        d = json.loads(raw, object_pairs_hook=_unique_pairs)
    except (ValueError, UnicodeError, RecursionError):
        raise ProbeFailure("report_invalid") from None
    if not isinstance(d,dict) or not isinstance(d.get("steps"),list):
        raise ProbeFailure("report_invalid")
    steps = {}
    for item in d["steps"]:
        if not isinstance(item,dict) or not isinstance(item.get("name"),str) or item["name"] in steps:
            raise ProbeFailure("step_shape")
        steps[item["name"]] = item.get("status")
    for name in BASE_STEPS + extra:
        if steps.get(name) != "ok":
            raise ProbeFailure("step_refused",name)
    if code or d.get("ok") is not True:
        raise ProbeFailure("probe_refused")
    try:
        tools = d["catalog"]["tools"]["tools"]
    except (TypeError, KeyError):
        raise ProbeFailure("catalogue_shape") from None
    if _names(tools) != expected:
        raise ProbeFailure("catalogue_mismatch")
    if descriptors is not None and _core(tools) != _core(descriptors):
        raise ProbeFailure("descriptor_mismatch")
    return {"status": "synthetic_probe_checked", "tool_count": len(expected)}


def _run(argv, env, cwd, seconds):
    # Bound each pipe independently; never return child stderr or raw exceptions.
    try:
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError:
        raise ProbeFailure("child_start") from None
    raw = bytearray()
    overflow = threading.Event()
    failed = threading.Event()

    def drain(pipe, cap, keep):
        seen = 0
        try:
            while chunk := pipe.read1(16384):
                seen += len(chunk)
                if seen > cap:
                    overflow.set()
                    proc.kill()
                    return
                if keep:
                    raw.extend(chunk)
        except OSError:
            failed.set()
            try:
                proc.kill()
            except OSError:
                pass

    threads = [threading.Thread(target=drain,args=(proc.stdout,MAX_REPORT,True),daemon=True),
               threading.Thread(target=drain,args=(proc.stderr,MAX_DIAGNOSTIC,False),daemon=True)]
    for t in threads:
        t.start()
    try:
        code = proc.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2)
        raise ProbeFailure("child_timeout") from None
    finally:
        for t in threads:
            t.join(timeout=1)
        # FileIO.close must not contend with an inherited pipe still reading.
        # The pinned direct HTTP client does not start stdio tool children.
        for t, pipe in zip(threads, (proc.stdout, proc.stderr)):
            if not t.is_alive():
                pipe.close()
    if any(t.is_alive() for t in threads) or overflow.is_set() or failed.is_set():
        raise ProbeFailure("child_transport")
    return code, bytes(raw)


def run_fixture_probe(*, executable, executable_sha256, fixture_root, fixture_ca,
                      resource, synthetic_bearer, expected_tools, extra_steps=(),
                      expected_descriptors=None):
    """Pinned Basic+full run on exact loopback HTTPS; return no child payload."""
    executable, root, ca = map(Path,(executable,fixture_root,fixture_ca))
    match = LOCAL.fullmatch(resource) if isinstance(resource,str) else None
    if not match or int(match[1]) > 65535:
        raise ProbeFailure("fixture_endpoint")
    if (not root.is_absolute() or not root.is_dir() or root.resolve(strict=True) != root
            or ca.parent != root or not _regular(ca)):
        raise ProbeFailure("fixture_path")
    if not isinstance(synthetic_bearer,str) or not (1 <= len(synthetic_bearer) <= 16384):
        raise ProbeFailure("fixture_token_shape")
    if (not isinstance(expected_tools,(set,frozenset)) or not expected_tools
            or not all(isinstance(n,str) and 1 <= len(n) <= 256 for n in expected_tools)):
        raise ProbeFailure("expected_catalogue_shape")
    extra = tuple(extra_steps)
    if len(set(extra)) != len(extra) or any(n not in EXTRA_STEPS for n in extra):
        raise ProbeFailure("step_policy")
    if expected_descriptors is not None and _names(expected_descriptors) != expected_tools:
        raise ProbeFailure("expected_catalogue_shape")
    _pin(executable,executable_sha256)
    try:
        with tempfile.TemporaryDirectory(prefix="probe-fixture-",dir=root) as tmp:
            work=Path(tmp)
            token=work/"token.json"
            with os.fdopen(os.open(token,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),"w",encoding="utf-8") as f:
                json.dump({"access_token":synthetic_bearer},f)
            argv=[str(executable),"run","--transport","streamable-http","--url",resource,
                  "--access-token-path",str(token),"--descriptor-profile","basic",
                  "--verbosity","full","--timeout-ms","4000"]
            if "catalog.contract" in extra:
                contract=work/"contract.json"
                with os.fdopen(os.open(contract,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),"w",encoding="utf-8") as f:
                    json.dump({"expected_tool_count":len(expected_tools),"required_tools":sorted(expected_tools)},f)
                argv.extend(("--catalog-contract",str(contract)))
            env={"HOME":str(work),"PATH":os.defpath,"NO_PROXY":"127.0.0.1",
                 "MCP_PROBE_ALLOWED_HOSTS":"127.0.0.1","MCP_PROBE_TOKEN_DIR":str(work),
                 "SSL_CERT_FILE":str(ca)}
            if os.name=="nt" and "SystemRoot" in os.environ:
                env["SystemRoot"]=os.environ["SystemRoot"]  # required by some Windows loaders
            return _evaluate(*_run(argv,env,work,18),expected_tools,extra,expected_descriptors)
    except OSError:
        raise ProbeFailure("fixture_io") from None
