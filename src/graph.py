import json, os
from dotenv import load_dotenv
from neo4j import GraphDatabase
from src.inventory import read_inventory
load_dotenv()
_driver = None

def driver():
    """Connexion créée au premier usage : importer le module ne demande plus NEO4J_PASSWORD."""
    global _driver
    if _driver is None:
        _driver = GraphDatabase.driver(os.getenv("NEO4J_URI", "bolt://localhost:7687"),
                                       auth=(os.getenv("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"]))
    return _driver

def read(q, **p):    # lecture seule : protège contre toute écriture
    with driver().session() as s: return s.execute_read(lambda tx: [r.data() for r in tx.run(q, **p)])
def write(q, **p):
    with driver().session() as s: return s.execute_write(lambda tx: tx.run(q, **p).consume())
def chunks(l, n=500):
    for i in range(0, len(l), n): yield l[i:i+n]
def load(f): return json.load(open(f"data/processed/{f}.json", encoding="utf-8"))

def load_graph():
    write("MATCH (n) DETACH DELETE n")
    for q in ["CREATE CONSTRAINT a IF NOT EXISTS FOR (x:Asset) REQUIRE x.id IS UNIQUE",
              "CREATE CONSTRAINT s IF NOT EXISTS FOR (x:Software) REQUIRE x.key IS UNIQUE",
              "CREATE CONSTRAINT c IF NOT EXISTS FOR (x:CVE) REQUIRE x.id IS UNIQUE",
              "CREATE CONSTRAINT t IF NOT EXISTS FOR (x:Technique) REQUIRE x.id IS UNIQUE"]: write(q)
    cpe = {s["key"]: s["cpe"] for s in load("software")}
    rows = [{**r, "key": f"{r['vendor']}:{r['product']}:{r['version']}"} for r in read_inventory()]
    for r in rows: r["cpe"] = cpe[r["key"]]
    for b in chunks(rows):
        write("""UNWIND $rows AS r
          MERGE (a:Asset {id:r.asset_id}) SET a.hostname=r.hostname, a.role=r.role,
                a.environment=r.environment, a.exposure=r.exposure, a.criticality=r.criticality
          MERGE (s:Software {key:r.key}) SET s.vendor=r.vendor, s.product=r.product, s.version=r.version, s.cpe=r.cpe
          MERGE (a)-[:RUNS]->(s)""", rows=b)
    for b in chunks(load("cves")):
        write("""UNWIND $rows AS r
          MERGE (c:CVE {id:r.id}) SET c.cvss=r.cvss, c.severity=r.severity, c.epss=r.epss,
                c.epss_percentile=r.epss_percentile, c.published=r.published, c.description=r.description,
                c.cwe=r.cwe, c.url=r.url
          WITH c, r UNWIND r.affects AS sk MATCH (s:Software {key:sk}) MERGE (c)-[:AFFECTS]->(s)""", rows=b)
    write("UNWIND $rows AS r MERGE (t:Technique {id:r.id}) SET t.name=r.name, t.tactic=r.tactic, t.url=r.url",
          rows=load("techniques"))
    for b in chunks(load("links")):
        write("UNWIND $rows AS r MATCH (c:CVE {id:r.cve}) MATCH (t:Technique {id:r.tech}) MERGE (c)-[:MAPPED_TO]->(t)", rows=b)

if __name__ == "__main__":
    load_graph()
    print(read("MATCH (c:CVE) RETURN count(c) AS cves"))