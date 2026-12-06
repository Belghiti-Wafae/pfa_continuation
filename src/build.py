import json, re, requests
from src.inventory import read_inventory
from src.match import cve_affects

RULES = [(r"remote code execution|execute arbitrary code", ["T1190"]),
         (r"command injection|execute arbitrary commands?", ["T1190", "T1059"]),
         (r"privilege escalation|gain privileges", ["T1068"]),
         (r"denial[- ]of[- ]service|crash", ["T1499"]),
         (r"path traversal|directory traversal", ["T1190", "T1005"]),
         (r"sql injection|deserializ", ["T1190"]),
         (r"cross-site scripting|\bxss\b", ["T1059.007"]),
         (r"authentication bypass|unauthenticated", ["T1190", "T1078"]),
         (r"sensitive information|information disclosure", ["T1005"])]

def techniques():
    out = {}
    for o in json.load(open("data/raw/attack.json", encoding="utf-8"))["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"): continue
        ref = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if ref:
            tac = [p["phase_name"] for p in o.get("kill_chain_phases", [])]
            out[ref["external_id"]] = dict(id=ref["external_id"], name=o["name"],
                                           tactic=tac[0] if tac else None, url=ref["url"])
    return out

def epss(ids):
    res = {}
    for i in range(0, len(ids), 100):
        r = requests.get("https://api.first.org/data/v1/epss", params={"cve": ",".join(ids[i:i+100])}, timeout=60)
        r.raise_for_status()
        for d in r.json()["data"]:
            res[d["cve"]] = (float(d["epss"]), float(d["percentile"]), d.get("date"))
    return res

if __name__ == "__main__":
    inv = read_inventory()
    soft = {f"{r['vendor']}:{r['product']}:{r['version']}": r for r in inv}
    cves = {}
    for v, p in sorted({(r["vendor"], r["product"]) for r in inv}):
        for c in json.load(open(f"data/raw/nvd_{v}__{p}.json", encoding="utf-8")):
            if c["status"] == "Rejected" or c["description"].startswith("** REJECT"): continue
            keys = [k for k, s in soft.items() if s["vendor"] == v and s["product"] == p
                    and cve_affects(c, v, p, s["version"])]
            if keys:
                e = cves.setdefault(c["id"], {**c, "affects": []})
                e["affects"] = sorted(set(e["affects"]) | set(keys))
    sc, techs, links = epss(sorted(cves)), techniques(), []
    for cid, c in cves.items():
        c["epss"], c["epss_percentile"], c["epss_date"] = sc.get(cid, (0.0, 0.0, None))
        c.pop("cpe_matches")
        text = (c["description"] or "").lower()
        found = [t for pat, ts in RULES if re.search(pat, text) for t in ts]
        for t in dict.fromkeys(found):
            if t in techs: links.append({"cve": cid, "tech": t})
    used = sorted({l["tech"] for l in links})
    json.dump(list(cves.values()), open("data/processed/cves.json", "w", encoding="utf-8"))
    json.dump([techs[t] for t in used], open("data/processed/techniques.json", "w"))
    json.dump(links, open("data/processed/links.json", "w"))
    json.dump([{"key": k, **{x: r[x] for x in ("vendor", "product", "version")},
                "cpe": f"cpe:2.3:a:{r['vendor']}:{r['product']}:{r['version']}:*:*:*:*:*:*:*"}
               for k, r in soft.items()], open("data/processed/software.json", "w"))
    print(len(cves), "CVE,", len(used), "techniques,", len(links), "liens")

# 29/11
#     python -m src.build
# 1027 CVE, 7 techniques, 680 liens