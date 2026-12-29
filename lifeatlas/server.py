import argparse
import json
import os
import secrets
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from .core import Store, FIELDS, STATES, dump

TOOLS = {
 "get_schema": ("List canonical field definitions; filter by category or query.", {}),
 "search_facts": ("Retrieve authorized assertions with optional field, category, entity, state and text filters.", {}),
 "propose_facts": ("Atomically propose up to 500 sourced assertions. Each needs field, label or entity, value and source. State defaults to unconfirmed.", {"items":{"type":"array","items":{"type":"object","properties":{"field":{"type":"string"},"label":{"type":"string"},"entity":{"type":"string"},"value":{},"source":{"type":"string"},"state":{"type":"string"},"start":{"type":"string"},"end":{"type":"string"},"evidence":{"type":"string"}},"required":["field","source"]}}}),
 "get_unknowns": ("Find explicit unknowns and relevant fields without a recorded assertion in a category.", {}),
 "get_conflicts": ("Find assertions with overlapping conflicting values in the authorized view.", {}),
 "get_history": ("Inspect change history for a readable fact ID.", {}),
 "review_fact": ("Owner only: change assertion state after reviewing evidence.", {"id":{"type":"string"},"state":{"type":"string"},"reason":{"type":"string"}}),
 "add_relationship": ("Link two entities visible through authorized facts; provide subject, object, predicate and source.", {"subject":{"type":"string"},"object":{"type":"string"},"predicate":{"type":"string"},"source":{"type":"string"}}),
 "get_relationships": ("Retrieve links between entities visible in the authorized view.", {}),
 "get_permissions": ("Inspect this credential's granted capabilities.", {}),
 "export_profile": ("Export authorized facts; bounded to 500 records per call. Owner may export full store via local CLI.", {}),
}
COMMON = {"purpose":{"type":"string"},"query":{"type":"string"},"category":{"type":"string"},"field":{"type":"string"},"entity":{"type":"string"},"state":{"type":"string"},"id":{"type":"string"},"limit":{"type":"integer"}}

def definitions():
    return [{"name":n,"description":d,"inputSchema":{"type":"object","properties":{**COMMON,**p},"required":["items"] if n=="propose_facts" else []}} for n,(d,p) in TOOLS.items()]

def dispatch(store, actor, name, a):
    purpose = a.get("purpose")
    if name == "get_schema":
        return [v for k,v in FIELDS.items() if (not a.get("category") or v["category"]==a["category"]) and (not a.get("query") or a["query"].lower() in k)]
    if name == "get_permissions":
        return actor["policy"]
    if name == "propose_facts":
        return store.batch(actor, a["items"], purpose)
    if name in {"search_facts","export_profile","get_conflicts","get_unknowns","get_history","get_relationships","add_relationship"}:
        facts = store.search(actor, {**a, "limit":500} if name not in {"search_facts"} else a)
        if name == "get_conflicts":
            ids = {f["id"] for f in facts}
            return [dict(r) for r in store.db.execute("SELECT * FROM changes WHERE state='conflict'") if r["fact"] in ids and r["reason"] in ids]
        if name == "get_unknowns":
            if not a.get("category"):
                raise ValueError("Category required")
            present = {f["field"] for f in facts if f["state"] not in {"unknown","declined","restricted"}}
            return [v for k,v in FIELDS.items() if v["category"]==a["category"] and k not in present and store.allowed(actor,"read",k,purpose)]
        if name == "get_history":
            if not a.get("id") or not facts:
                raise PermissionError("Fact unavailable")
            return [dict(r) for r in store.db.execute("SELECT * FROM changes WHERE fact=?", (a["id"],))]
        if name in {"get_relationships","add_relationship"}:
            ids = {f["entity"] for f in facts}
            if name == "add_relationship":
                store.require(actor,"write",purpose=purpose)
                if "*" not in actor["policy"].get("actions",[]):
                    raise PermissionError("Relationship writes require owner")
                if a["subject"] not in ids or a["object"] not in ids:
                    raise ValueError("Both entities must have visible facts")
                import uuid
                ident = str(uuid.uuid4())
                store.db.execute("INSERT INTO links VALUES(?,?,?,?,?)",(ident,a["subject"],a["predicate"],a["object"],a["source"]))
                store.db.commit()
                store.log(actor["id"],"link",ident)
                return {"id":ident}
            return [dict(r) for r in store.db.execute("SELECT * FROM links") if r["subject"] in ids and r["object"] in ids]
        return facts
    if name == "review_fact":
        return store.review(actor,a["id"],a["state"],a.get("reason","owner review"))
    raise ValueError("Unknown tool")

def rpc(store, actor, msg):
    method = msg.get("method")
    if method == "initialize":
        return {"protocolVersion":msg.get("params",{}).get("protocolVersion","2024-11-05"),"capabilities":{"tools":{}},"serverInfo":{"name":"lifeatlas","version":"0.1.0"}}
    if method == "ping": return {}
    if method == "tools/list": return {"tools":definitions()}
    if method == "tools/call":
        p = msg["params"]
        try:
            result = dispatch(store,actor,p["name"],p.get("arguments",{}))
            return {"content":[{"type":"text","text":dump(result)}]}
        except (ValueError,KeyError,PermissionError,TypeError) as e:
            return {"isError":True,"content":[{"type":"text","text":str(e)}]}
    raise ValueError("Method not found")

def response(store, actor, msg):
    if "id" not in msg: return None
    try: return {"jsonrpc":"2.0","id":msg["id"],"result":rpc(store,actor,msg)}
    except (ValueError,KeyError,TypeError) as e:
        return {"jsonrpc":"2.0","id":msg["id"],"error":{"code":-32602,"message":str(e)}}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=["serve","stdio","init","grant","revoke","export"])
    parser.add_argument("--db",default="lifeatlas.db")
    parser.add_argument("--port",type=int,default=8765)
    parser.add_argument("--name",default="agent")
    parser.add_argument("--policy",default="{}")
    parser.add_argument("--id")
    args=parser.parse_args()
    os.umask(0o077)
    store=Store(args.db)
    ownerfile=Path(args.db+".owner")
    if args.mode=="init":
        if ownerfile.exists(): raise SystemExit("Owner credential already exists")
        token=store.grant("owner",{"actions":["*"]})["token"]
        ownerfile.write_text(token)
        print("Owner credential saved to",ownerfile)
        return
    if args.mode=="grant":
        print(dump(store.grant(args.name,json.loads(args.policy))))
        return
    if args.mode=="revoke":
        store.db.execute("UPDATE agents SET revoked=1 WHERE id=? AND name != 'owner'",(args.id,))
        store.db.commit()
        store.log("owner","revoke",args.id)
        return
    if args.mode=="export":
        print(dump(store.search(store.auth(ownerfile.read_text().strip()),{"limit":500})))
        return
    if args.mode=="stdio":
        token=os.environ.get("LIFEATLAS_TOKEN","")
        store.auth(token)
        for line in sys.stdin:
            try:
                out=response(store,store.auth(token),json.loads(line))
                if out is not None: print(dump(out),flush=True)
            except Exception as e:
                print(str(e),file=sys.stderr)
        return
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def send(self,status,data,ctype="application/json"):
            self.send_response(status)
            self.send_header("Content-Type",ctype)
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.end_headers()
            self.wfile.write(data.encode())
        def do_GET(self):
            if self.path=="/":
                self.send(200,Path(__file__).with_name("dashboard.html").read_text(),"text/html; charset=utf-8")
            else: self.send(404,"{}")
        def do_POST(self):
            try:
                if self.headers.get("Origin") not in (None,f"http://127.0.0.1:{args.port}",f"http://localhost:{args.port}"):
                    raise PermissionError("Origin denied")
                token=self.headers.get("Authorization","").removeprefix("Bearer ")
                actor=store.auth(token)
                length=int(self.headers.get("Content-Length",0))
                if length>2_000_000: raise ValueError("Request too large")
                data=json.loads(self.rfile.read(length))
                if self.path=="/mcp": result=response(store,actor,data)
                elif self.path.startswith("/v1/"): result=dispatch(store,actor,self.path[4:],data)
                else: self.send(404,"{}"); return
                self.send(200,dump(result))
            except PermissionError as e: self.send(403,dump({"error":str(e)}))
            except (ValueError,KeyError,TypeError) as e: self.send(400,dump({"error":str(e)}))
    print(f"LifeAtlas listening on http://127.0.0.1:{args.port}",flush=True)
    HTTPServer(("127.0.0.1",args.port),Handler).serve_forever()

if __name__=="__main__": main()
