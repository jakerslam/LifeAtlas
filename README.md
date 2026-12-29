# LifeAtlas
Your life, mapped. A standalone, local first personal knowledge service for authorized agents.

## Run
Python 3.11+; no runtime dependencies.
```sh
python3 -m lifeatlas.server init
python3 -m lifeatlas.server serve
```
Open http://127.0.0.1:8765 and enter the contents of `lifeatlas.db.owner`. Keep this credential private. Use `--db PATH` to select another database.

Create a scoped agent credential:
```sh
python3 -m lifeatlas.server grant --name coding-agent --policy '{"actions":["read","write"],"categories":["technology"],"purposes":["coding"]}'
```
Pass the returned token as a Bearer credential for HTTP, or set LIFEATLAS_TOKEN in the environment of `python3 -m lifeatlas.server stdio`. Revoke with `python3 -m lifeatlas.server revoke --id ID`.

## Interfaces
POST JSON to `/v1/TOOL_NAME` with Authorization: Bearer TOKEN. POST JSON RPC to `/mcp`, or use newline-delimited MCP over stdio. MCP tools/list describes operations. Example body for propose_facts:
```json
{"purpose":"coding","items":[{"field":"technology.device.model","label":"Work laptop","value":"ExampleBook","source":"user:statement"}]}
```
Retrieve with search_facts and the same purpose. Proposals remain unconfirmed until owner review. Use get_schema to discover fields, get_unknowns with a category to identify missing fields, and get_conflicts to inspect conflicting claims.

## Demonstration
```sh
python3 -m lifeatlas.demo
python3 -m unittest discover -s tests
```

## Architecture
SQLite stores typed entities, assertions, links, changes, grants and audit events. The same dispatcher serves REST and MCP. Assertions record learning time separately from effective dates. Duplicate submissions retain evidence references in change history. Conflicts are retained for review. The ontology contains 671 entity attributes in ontology.txt; field IDs are stable names. PsychMap remains independent; exchange subject references and scoped context through an authorized adapter.

## Limits and roadmap
This is a local development release. SQLite files are not encrypted; use an encrypted disk and protected backups. HTTP binds loopback only; remote access requires TLS and a hardened identity gateway. One database represents one individual. No automatic source extraction, external model integration, full data erasure, grant management UI, restoration workflow, or mature entity resolution yet. Dashboard views are bounded to 500 facts. Deletion marks an assertion rather than erasing its stored contents. Disclosure authorization is not yet implemented; do not forward retrieved information without separate consent.

Next: implement field-level disclosure grants and owner consent flows, full export and erasure, incremental search and pagination, reviewed extraction, temporal reconciliation, and larger benchmark datasets. See docs/architecture.md for decisions and references.
