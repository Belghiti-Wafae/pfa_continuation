"""A4 - Démonstration : une nouvelle CVE FICTIVE ajoutée apparaît dans le bulletin avec sa justification.
Par défaut la CVE est supprimée à la fin (--keep pour la garder), afin de ne pas polluer A1/A2/A3."""
import argparse
import json

from src.graph import read, write
from src.writer import facts, render_bulletin

Q_ADD = """MERGE (c:CVE {id:$id}) SET c.cvss=$cvss, c.severity=$severity, c.epss=$epss, c.epss_percentile=$pct,
           c.published=$published, c.description=$description, c.cwe=$cwe, c.url=$url, c.fictive=true
           WITH c UNWIND $keys AS k MATCH (s:Software {key:k}) MERGE (c)-[:AFFECTS]->(s)
           WITH DISTINCT c MATCH (t:Technique {id:'T1190'}) MERGE (c)-[:MAPPED_TO]->(t)"""


def add_fictive(cve):
    target = read("MATCH (s:Software {product:$p}) RETURN s.key AS key", p=cve["product"])
    if not target:
        raise SystemExit("Aucun logiciel cible dans le graphe : lancer 'python -m src.graph' d'abord")
    write(Q_ADD, id=cve["id"], cvss=cve["cvss"], severity=cve["severity"], epss=cve["epss"],
          pct=cve["epss_percentile"], published=cve["published"], description=cve["description"],
          cwe=cve["cwe"], url=cve["url"], keys=[t["key"] for t in target])


def cleanup(cve_id):
    write("MATCH (c:CVE {id:$id}) DETACH DELETE c", id=cve_id)


def run(top=20, keep=False, with_analysis=False, path="demo/new_cve.json"):
    cve = json.load(open(path, encoding="utf-8"))
    avant = facts(top)
    open("output/bulletin_avant.md", "w", encoding="utf-8").write(render_bulletin(top, avant, with_analysis))
    add_fictive(cve)
    try:
        apres = facts(top)
        open("output/bulletin_apres.md", "w", encoding="utf-8").write(render_bulletin(top, apres, with_analysis))
    finally:
        if not keep:
            cleanup(cve["id"])
    hit = next((f for f in apres if f["cve"] == cve["id"]), None)
    print(f"Avant : {cve['id']} dans le top {top} ? {any(f['cve'] == cve['id'] for f in avant)}")
    print(f"Après : {cve['id']} dans le top {top} ? {hit is not None}")
    if hit:
        print(f"Rang {hit['rank']} - {hit['justification'] if 'justification' in hit else ''}")
    return hit


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--top", type=int, default=20)
    p.add_argument("--keep", action="store_true", help="ne pas supprimer la CVE fictive à la fin")
    p.add_argument("--llm", action="store_true")
    a = p.parse_args()
    run(a.top, a.keep, a.llm)
