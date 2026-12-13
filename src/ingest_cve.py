"""Agent de collecte : va chercher UNE CVE par identifiant dans NVD, vérifie si elle touche le parc,
récupère son EPSS, l'associe à ATT&CK (heuristique) et la charge dans le graphe (A4)."""
import re
import sys

from src.build import RULES, epss, techniques
from src.collect import get, normalise
from src.graph import read, write
from src.match import cve_affects

Q_CVE = """MERGE (c:CVE {id:$id}) SET c.cvss=$cvss, c.severity=$sev, c.epss=$e, c.epss_percentile=$p,
           c.published=$pub, c.description=$desc, c.cwe=$cwe, c.url=$url
           WITH c UNWIND $keys AS k MATCH (s:Software {key:k}) MERGE (c)-[:AFFECTS]->(s)"""


def ingest(cve_id):
    data = get({"cveId": cve_id})
    if not data.get("vulnerabilities"):
        return {"ingested": False, "reason": "CVE introuvable dans NVD"}
    c = normalise(data["vulnerabilities"][0])
    soft = read("MATCH (s:Software) RETURN s.key AS key, s.vendor AS vendor, s.product AS product, s.version AS version")
    keys = [s["key"] for s in soft if cve_affects(c, s["vendor"], s["product"], s["version"])]
    if not keys:
        return {"ingested": False, "reason": "aucun logiciel du parc concerné"}
    e = epss([cve_id]).get(cve_id, (0.0, 0.0, None))
    known = techniques()
    text = (c["description"] or "").lower()
    found = [t for pat, ts in RULES if re.search(pat, text) for t in ts]
    mapped = [t for t in dict.fromkeys(found) if t in known]
    write(Q_CVE, id=cve_id, cvss=c["cvss"], sev=c["severity"], e=e[0], p=e[1], pub=c["published"],
          desc=c["description"], cwe=c["cwe"], url=c["url"], keys=keys)
    for t in mapped:
        write("MERGE (t:Technique {id:$id}) SET t.name=$n, t.tactic=$tac, t.url=$u",
              id=t, n=known[t]["name"], tac=known[t]["tactic"], u=known[t]["url"])
        write("MATCH (c:CVE {id:$c}), (t:Technique {id:$t}) MERGE (c)-[:MAPPED_TO]->(t)", c=cve_id, t=t)
    return {"ingested": True, "affects": keys, "techniques": mapped, "epss": e[0], "cvss": c["cvss"]}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage : python -m src.ingest_cve CVE-AAAA-NNNN")
    print(ingest(sys.argv[1]))
