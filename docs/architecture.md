# Architecture decisions

## Storage
SQLite was chosen over a graph database or RDF store for transactional local deployment, portability and zero service dependencies. Entities and links retain graph structure. SQLite does not provide native encryption in this implementation. Separate learned and effective times support basic temporal filtering during conflict detection.

## Authorization
Opaque random credentials are hashed in storage. Each grant specifies actions, purpose and categories or fields. Restricted fields require an additional sensitive grant. Owner credentials are stored in a local file created with a restrictive umask. The HTTP server checks browser origins and binds loopback. Audit records track operations without copying fact values. This is not a hardened multi tenant service.

## Interoperability
PsychMap documentation describes narrow purpose scoped retrieval and owner review. LifeAtlas uses the same principles without importing PsychMap code. Its ontology describes concrete facts rather than psychological interpretations.

## Reference catalog
- [W3C PROV overview](https://www.w3.org/TR/prov-overview/): provenance concepts; source references and acquisition history are a lightweight starting point, not a full PROV implementation.
- [SQLite isolation](https://sqlite.org/isolation.html): transaction behavior and WAL.
- [MCP specification](https://modelcontextprotocol.io/specification): tool discovery and JSON RPC transport.

## Evaluation
The synthetic demo exercises a scoped write, owner confirmation and fresh credential authentication for retrieval. Unit tests cover duplicate detection, conflict retention and denied access. Larger precision, recall, retrieval and question reduction benchmarks remain to be built.
