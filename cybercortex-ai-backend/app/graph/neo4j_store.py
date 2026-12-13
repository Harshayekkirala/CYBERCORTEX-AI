"""Optional Neo4j mirror of the SQLite knowledge graph (enabled only when CC_NEO4J_URI is set).

SQLite remains the system of record; the mirror uses the same deterministic node/edge IDs and MERGE, so
re-running it is idempotent. Constraints: docs/neo4j_constraints.cypher.
NOTE: this module was not executed against a live Neo4j server in this project's test environment.
"""
from __future__ import annotations

import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.config import ROOT, get_settings


def enabled() -> bool:
    return bool(get_settings().neo4j_uri)


def mirror(s: Session, dataset_id: str) -> dict:
    from neo4j import GraphDatabase  # optional dependency (pip install '.[neo4j]')

    st = get_settings()
    driver = GraphDatabase.driver(st.neo4j_uri, auth=(st.neo4j_user, st.neo4j_password))
    nodes = [{"id": n.node_id, "type": n.node_type, "label": n.label, "props": json.dumps(n.props), "dataset": n.dataset_id}
             for n in s.scalars(select(m.GraphNode).where(m.GraphNode.dataset_id == dataset_id))]
    edges = [{"id": e.edge_id, "src": e.source, "dst": e.target, "rel": e.rel_type, "basis": e.basis, "method": e.method,
              "evidence": e.evidence_event_ids, "first": e.first_seen.isoformat() if e.first_seen else None,
              "last": e.last_seen.isoformat() if e.last_seen else None, "dataset": e.dataset_id}
             for e in s.scalars(select(m.GraphEdge).where(m.GraphEdge.dataset_id == dataset_id))]
    with driver.session() as ses:
        for stmt in (ROOT / "docs" / "neo4j_constraints.cypher").read_text().split(";"):
            if stmt.strip():
                ses.run(stmt)
        ses.run("UNWIND $rows AS r MERGE (n:Entity {id: r.id}) SET n.type = r.type, n.label = r.label, n.props = r.props, n.dataset = r.dataset", rows=nodes)
        ses.run("UNWIND $rows AS r MATCH (a:Entity {id: r.src}), (b:Entity {id: r.dst}) "
                "MERGE (a)-[x:REL {id: r.id}]->(b) SET x.type = r.rel, x.basis = r.basis, x.method = r.method, x.evidence = r.evidence, "
                "x.first_seen = r.first, x.last_seen = r.last, x.dataset = r.dataset", rows=edges)
    driver.close()
    return {"nodes": len(nodes), "edges": len(edges)}
