// Neo4j constraints for the optional knowledge-graph mirror (app/graph/neo4j_store.py).
// Node and relationship IDs are deterministic hashes produced by the SQLite graph builder.
CREATE CONSTRAINT entity_id IF NOT EXISTS FOR (n:Entity) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT rel_id IF NOT EXISTS FOR ()-[r:REL]-() REQUIRE r.id IS UNIQUE;
CREATE INDEX entity_type IF NOT EXISTS FOR (n:Entity) ON (n.type);
CREATE INDEX entity_dataset IF NOT EXISTS FOR (n:Entity) ON (n.dataset)
