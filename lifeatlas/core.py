"""Deterministic, subject-local assertion store."""
import hashlib
import json
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path


def now():
    return datetime.now(timezone.utc).isoformat()


def uid():
    return str(uuid.uuid4())


def dump(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"))


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


FIELDS = {}
for line in Path(__file__).with_name("ontology.txt").read_text().splitlines():
    if not line.strip():
        continue
    entity, attrs = line.split("|")
    for attr in attrs.split():
        key = entity + "." + attr
        FIELDS[key] = {"id": key, "entity_type": entity, "category": entity.split(".")[0],
                       "type": "number" if attr in {"amount", "numeric_value", "cost", "monthly_cost", "rent_amount", "team_size", "weekly_hours", "duration_days", "duration_minutes", "years_experience", "credit_hours", "bedroom_count", "floor_area", "ownership_share", "interest_rate", "odometer_distance", "mileage", "model_year"} else "text",
                       "sensitivity": "restricted" if entity.startswith(("health.", "finance.product")) or attr in {"address", "compensation_amount", "credential_id", "numeric_value"} else "normal",
                       "description": attr.replace("_", " ").capitalize() + " of a " + entity.split(".")[1].replace("_", " ")}
STATES = {"unknown", "inferred", "unconfirmed", "confirmed", "verified", "contradictory", "stale", "historical", "not_applicable", "declined", "restricted", "deleted"}


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, token TEXT UNIQUE, name TEXT, policy TEXT, revoked INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS entities(id TEXT PRIMARY KEY, type TEXT NOT NULL, label TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS facts(id TEXT PRIMARY KEY, entity TEXT REFERENCES entities(id), field TEXT NOT NULL, value TEXT NOT NULL, state TEXT NOT NULL, source TEXT NOT NULL, evidence TEXT, learned TEXT NOT NULL, verified TEXT, start TEXT, end TEXT, confidence REAL, sensitivity TEXT, agent TEXT, supersedes TEXT);
        CREATE INDEX IF NOT EXISTS fact_lookup ON facts(field,entity);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, time TEXT, agent TEXT, action TEXT, target TEXT);
        CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY, fact TEXT, time TEXT, agent TEXT, state TEXT, reason TEXT);
        CREATE TABLE IF NOT EXISTS links(id TEXT PRIMARY KEY, subject TEXT REFERENCES entities(id), predicate TEXT, object TEXT REFERENCES entities(id), source TEXT);
        """)
        self.db.commit()

    def log(self, agent, action, target=""):
        self.db.execute("INSERT INTO audit(time,agent,action,target) VALUES(?,?,?,?)", (now(), agent, action, str(target)))
        self.db.commit()

    def grant(self, name, policy):
        token = secrets.token_urlsafe(32)
        ident = uid()
        self.db.execute("INSERT INTO agents(id,token,name,policy) VALUES(?,?,?,?)", (ident, digest(token), name, dump(policy)))
        self.db.commit()
        self.log("owner", "grant", ident)
        return {"id": ident, "token": token}

    def auth(self, token):
        row = self.db.execute("SELECT * FROM agents WHERE token=? AND revoked=0", (digest(token),)).fetchone()
        if not row:
            raise PermissionError("Invalid or revoked credential")
        return {"id": row["id"], "policy": json.loads(row["policy"])}

    def allowed(self, actor, action, field=None, purpose=None):
        p = actor["policy"]
        if "*" in p.get("actions", []):
            return True
        if action not in p.get("actions", []) or purpose not in p.get("purposes", []):
            return False
        if field:
            f = FIELDS[field]
            if field not in p.get("fields", []) and f["category"] not in p.get("categories", []):
                return False
            if f["sensitivity"] == "restricted" and not p.get("sensitive", False):
                return False
        return True

    def require(self, actor, action, field=None, purpose=None):
        if not self.allowed(actor, action, field, purpose):
            raise PermissionError("Permission denied")

    def entity(self, typ, label):
        if typ not in {f["entity_type"] for f in FIELDS.values()} or not isinstance(label, str) or not label.strip():
            raise ValueError("Invalid entity type or label")
        row = self.db.execute("SELECT id FROM entities WHERE type=? AND label=?", (typ, label)).fetchone()
        if row:
            return row["id"]
        ident = uid()
        self.db.execute("INSERT INTO entities VALUES(?,?,?)", (ident, typ, label))
        return ident

    def propose(self, actor, item, purpose):
        field = item["field"]
        if field not in FIELDS:
            raise ValueError("Unknown field")
        self.require(actor, "write", field, purpose)
        f = FIELDS[field]
        state = item.get("state", "unconfirmed")
        if state not in {"unconfirmed", "inferred", "unknown", "not_applicable", "declined", "restricted"}:
            raise ValueError("Owner review required for verification")
        value = item.get("value")
        if state in {"unknown", "not_applicable", "declined", "restricted"}:
            if value is not None:
                raise ValueError("Knowledge state requires null value")
        elif f["type"] == "number":
            if type(value) not in (int, float):
                raise ValueError("Expected number")
        elif not isinstance(value, str) or not value.strip():
            raise ValueError("Expected nonempty text")
        source = item.get("source")
        if not isinstance(source, str) or not source.strip():
            raise ValueError("Source reference required")
        confidence = item.get("confidence")
        if confidence is not None and not 0 <= confidence <= 1:
            raise ValueError("Invalid confidence")
        start, end = item.get("start"), item.get("end")
        for d in (start, end):
            if d:
                datetime.fromisoformat(d)
        if start and end and start > end:
            raise ValueError("Invalid interval")
        entity = item.get("entity")
        if entity:
            row = self.db.execute("SELECT type FROM entities WHERE id=?", (entity,)).fetchone()
            if not row or row["type"] != f["entity_type"]:
                raise ValueError("Entity type mismatch")
        else:
            entity = self.entity(f["entity_type"], item["label"])
        val = dump(value)
        existing = self.db.execute("SELECT id FROM facts WHERE entity=? AND field=? AND value=? AND state NOT IN ('deleted') AND start IS ? AND end IS ?", (entity, field, val, start, end)).fetchone()
        if existing:
            self.db.execute("INSERT INTO changes(fact,time,agent,state,reason) VALUES(?,?,?,?,?)", (existing["id"], now(), actor["id"], "evidence", source))
            return {"id": existing["id"], "duplicate": True}
        ident = uid()
        conflicts = []
        if value is not None:
            for row in self.db.execute("SELECT id,value,state,start,end FROM facts WHERE entity=? AND field=? AND state IN ('confirmed','verified','unconfirmed','inferred')", (entity, field)):
                if row["value"] != val and not ((end and row["start"] and end < row["start"]) or (row["end"] and start and row["end"] < start)):
                    conflicts.append(row["id"])
        self.db.execute("INSERT INTO facts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (ident, entity, field, val, state, source, item.get("evidence"), now(), None, start, end, confidence, f["sensitivity"], actor["id"], None))
        self.db.execute("INSERT INTO changes(fact,time,agent,state,reason) VALUES(?,?,?,?,?)", (ident, now(), actor["id"], state, "proposed"))
        for conflict in conflicts:
            self.db.execute("INSERT INTO changes(fact,time,agent,state,reason) VALUES(?,?,?,?,?)", (ident, now(), actor["id"], "conflict", conflict))
        return {"id": ident, "conflicts": conflicts}

    def batch(self, actor, items, purpose):
        if not isinstance(items, list) or len(items) > 500:
            raise ValueError("Expected at most 500 items")
        try:
            result = [self.propose(actor, item, purpose) for item in items]
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        self.log(actor["id"], "write", len(result))
        return result

    def search(self, actor, args):
        purpose = args.get("purpose")
        self.require(actor, "read", purpose=purpose)
        rows = self.db.execute("SELECT f.*,e.label,e.type FROM facts f JOIN entities e ON e.id=f.entity WHERE f.state != 'deleted' ORDER BY f.learned DESC")
        out = []
        limit = max(1, min(int(args.get("limit", 50)), 500))
        for r in rows:
            if not self.allowed(actor, "read", r["field"], purpose):
                continue
            d = dict(r)
            if args.get("field") and d["field"] != args["field"]:
                continue
            if args.get("category") and not d["field"].startswith(args["category"] + "."):
                continue
            if args.get("id") and d["id"] != args["id"]:
                continue
            if args.get("entity") and d["entity"] != args["entity"]:
                continue
            if args.get("state") and d["state"] != args["state"]:
                continue
            d["value"] = json.loads(d["value"])
            if args.get("query") and args["query"].lower() not in dump(d).lower():
                continue
            out.append(d)
            if len(out) >= limit:
                break
        self.log(actor["id"], "read", len(out))
        return out

    def review(self, actor, ident, state, reason):
        if "*" not in actor["policy"].get("actions", []):
            raise PermissionError("Owner review required")
        if state not in STATES:
            raise ValueError("Invalid state")
        row = self.db.execute("SELECT id FROM facts WHERE id=?", (ident,)).fetchone()
        if not row:
            raise ValueError("Fact not found")
        self.db.execute("UPDATE facts SET state=?, verified=? WHERE id=?", (state, now() if state in {"confirmed", "verified"} else None, ident))
        self.db.execute("INSERT INTO changes(fact,time,agent,state,reason) VALUES(?,?,?,?,?)", (ident, now(), actor["id"], state, reason))
        self.db.commit()
        self.log(actor["id"], "review", ident)
        return {"id": ident, "state": state}
