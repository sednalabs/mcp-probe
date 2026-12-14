"""Synthetic local tools/list pagination checks; no remote endpoints."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

TOKENS = {"padded":" \tpadded-fixture \n", "whitespace":" \t\n", "empty":""}

def server(mode,counter_path):
    n=0
    with open(counter_path,"w",encoding="ascii") as counts:
        for line in sys.stdin:
            msg=json.loads(line)
            if "id" not in msg:
                continue
            method=msg["method"]
            out={"jsonrpc":"2.0","id":msg["id"]}
            if method=="initialize":
                out["result"]={"protocolVersion":msg["params"]["protocolVersion"],
                               "capabilities":{"tools":{}},
                               "serverInfo":{"name":"opaque-cursor-fixture","version":"1"}}
            elif method=="ping":
                out["result"]={}
            elif method=="tools/list":
                n+=1;counts.write("1\n");counts.flush()
                assert n<=64,"probe sent a 65th request"
                expected=None if n==1 else f"opaque-{n-1}" if mode.startswith("cap") else TOKENS.get(mode)
                actual=msg.get("params",{}).get("cursor")
                if actual!=expected or (mode in TOKENS and n>2):
                    out["error"]={"code":-32602,"message":"fixture cursor mismatch"}
                else:
                    out["result"]={"tools":[{"name":f"tool_{n}","description":"fixture",
                                             "inputSchema":{"type":"object","properties":{}}}]}
                    if mode=="cap_loop" or (mode=="cap_final" and n<64):
                        out["result"]["nextCursor"]=f"opaque-{n}"
                    elif mode in TOKENS and n==1:
                        out["result"]["nextCursor"]=TOKENS[mode]
            else:
                out["error"]={"code":-32601,"message":"fixture method unavailable"}
            print(json.dumps(out),flush=True)

def run(binary,pin,known_old=False):
    binary=Path(binary)
    assert binary.is_absolute() and binary.is_file() and binary.resolve()==binary
    with binary.open("rb") as f:
        assert hashlib.file_digest(f,"sha256").hexdigest()==pin
    env={"PATH":os.defpath,"MCP_PROBE_ALLOW_STDIO":"1"}
    if os.name=="nt":
        env["SystemRoot"]=os.environ["SystemRoot"]
    for mode in ("padded","whitespace","empty","final_absent","cap_final","cap_loop"):
        with tempfile.TemporaryDirectory(prefix="opaque-cursor-") as tmp:
            counter=Path(tmp)/"count"
            env["HOME"]=tmp
            cmd=[str(binary),"run","--transport","stdio","--command",str(Path(sys.executable).resolve()),
                 "--arg","-I","--arg","-B","--arg",str(Path(__file__).resolve()),"--arg","--server",
                 "--arg",mode,"--arg",str(counter),"--descriptor-profile","basic","--verbosity","full",
                 "--log-level","info","--log-format","json","--timeout-ms","3000"]
            r=subprocess.run(cmd,cwd=tmp,env=env,capture_output=True,timeout=12)
            data=json.loads(r.stdout)
            step,=[s for s in data["steps"] if s["name"]=="tools.list"]
            pages=[json.loads(line) for line in r.stderr.decode().splitlines()
                   if line.startswith("{") and '"probe.tools.list.page.ok"' in line]
            present=[p.get("next_cursor_present",p.get("extra",{}).get("next_cursor_present")) for p in pages]
            calls=len(counter.read_text(encoding="ascii").splitlines())
            if mode=="cap_loop":
                assert step["status"]!="ok" and calls==64 and present==[True]*64
                assert "exceeded 64 pages" in json.dumps(step)
            elif known_old and mode=="padded":
                assert step["status"]!="ok" and calls==2 and present==[True]
            elif known_old and mode in ("whitespace","empty"):
                assert step["status"]=="ok" and calls==1 and present==[False]
            else:
                n=64 if mode=="cap_final" else 1 if mode=="final_absent" else 2
                assert step["status"]=="ok" and calls==n and present==[True]*(n-1)+[False],(mode,present)
                assert step["data"]["page_count"]==n
                assert [x["name"] for x in data["catalog"]["tools"]["tools"]]==[f"tool_{i}" for i in range(1,n+1)]
            print(f"{mode}: calls={calls}, logged={len(present)}, tools_status={step['status']}")

if __name__=="__main__":
    if len(sys.argv)==4 and sys.argv[1]=="--server":
        server(*sys.argv[2:])
    elif len(sys.argv) in (3,4) and (len(sys.argv)==3 or sys.argv[3]=="--known-old"):
        run(*sys.argv[1:3],known_old=len(sys.argv)==4)
    else:
        raise SystemExit("usage: test_tools_opaque_cursor.py ABSOLUTE_PROBE SHA256 [--known-old]")
