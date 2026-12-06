import math
W = {"cvss": 0.30, "epss": 0.45, "crit": 0.25}
EXPO = {"internet": 1.0, "internal": 0.85}

def epss_norm(e):  # EPSS est très asymétrique : l'échelle log évite qu'il soit écrasé
    return min(1.0, math.log10(1 + 99 * max(0.0, e)) / 2)

def pair_score(cvss, epss, crit, exposure, w=W):
    base = w["cvss"] * (cvss or 0) / 10 + w["epss"] * epss_norm(epss or 0) + w["crit"] * (crit or 0) / 5
    return round(100 * base * EXPO.get(exposure, 0.85), 2)

PAIRS = """MATCH (a:Asset)-[:RUNS]->(:Software)<-[:AFFECTS]-(c:CVE)
RETURN DISTINCT a.id AS asset, a.hostname AS hostname, a.criticality AS crit, a.exposure AS exposure,
       c.id AS cve, coalesce(c.cvss,0.0) AS cvss, coalesce(c.epss,0.0) AS epss"""

def aggregate(pairs, w=W):
    per = {}
    for p in pairs:
        s = pair_score(p["cvss"], p["epss"], p["crit"], p["exposure"], w)
        d = per.setdefault(p["cve"], dict(cve=p["cve"], cvss=p["cvss"], epss=p["epss"], score=0.0, assets=[]))
        d["assets"].append(dict(asset=p["asset"], hostname=p["hostname"], criticality=p["crit"],
                                exposure=p["exposure"], score=s))
        d["score"] = max(d["score"], s)
    for d in per.values(): d["assets"].sort(key=lambda a: (-a["score"], a["asset"]))
    return per

def ranked(per): return sorted(per.values(), key=lambda d: (-d["score"], d["cve"]))

