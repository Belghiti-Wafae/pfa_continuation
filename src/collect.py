import json, os, time, requests
from dotenv import load_dotenv
from src.inventory import read_inventory
load_dotenv()
KEY = os.getenv("NVD_API_KEY") or None
PAUSE = 0.8 if KEY else 6.5          # sans clé : 5 requêtes / 30 s
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
STIX = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

def get(params):
    for i in range(6):
        r = requests.get(NVD, params=params, headers={"apiKey": KEY} if KEY else {}, timeout=90)
        if r.status_code == 200: return r.json()
        if r.status_code in (403, 429, 503): time.sleep(30 * (i + 1)); continue
        r.raise_for_status()
    raise RuntimeError("NVD indisponible")

def normalise(item):
    c = item["cve"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
    cvss = sev = None
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        m = c.get("metrics", {}).get(k)
        if m:
            cvss = m[0]["cvssData"]["baseScore"]
            sev = m[0]["cvssData"].get("baseSeverity") or m[0].get("baseSeverity"); break
    cwes = [x["value"] for w in c.get("weaknesses", []) for x in w["description"] if x["lang"] == "en"]
    matches = [{k: m[k] for k in ("vulnerable","criteria","versionStartIncluding","versionStartExcluding",
               "versionEndIncluding","versionEndExcluding") if k in m}
               for conf in c.get("configurations", []) for n in conf["nodes"] for m in n.get("cpeMatch", [])]
    return dict(id=c["id"], published=(c.get("published") or "")[:10], description=desc,
                status=c.get("vulnStatus"), cvss=cvss, severity=sev, cwe=cwes[0] if cwes else None,
                cwes=cwes, cpe_matches=matches, url=f"https://nvd.nist.gov/vuln/detail/{c['id']}")

def fetch_product(vendor, product):
    path = f"data/raw/nvd_{vendor}__{product}.json"
    if os.path.exists(path): return json.load(open(path))
    out, start = [], 0
    while True:
        d = get({"virtualMatchString": f"cpe:2.3:a:{vendor}:{product}", "resultsPerPage": 2000, "startIndex": start})
        out += [normalise(v) for v in d.get("vulnerabilities", [])]
        start += d.get("resultsPerPage", 2000)
        if start >= d.get("totalResults", 0): break
        time.sleep(PAUSE)
    json.dump(out, open(path, "w"), ensure_ascii=False); time.sleep(PAUSE)
    return out

if __name__ == "__main__":
    for v, p in sorted({(r["vendor"], r["product"]) for r in read_inventory()}):
        print(v, p, len(fetch_product(v, p)), "CVE")
    for url, f in ((KEV, "kev.json"), (STIX, "attack.json")):
        if not os.path.exists(f"data/raw/{f}"):
            open(f"data/raw/{f}", "w", encoding="utf-8").write(requests.get(url, timeout=120).text)


#apache http_server 372 CVE
# apache log4j 20 CVE
# apache tomcat 276 CVE
# atlassian confluence_server 50 CVE
# f5 nginx 41 CVE
# grafana grafana 104 CVE
# jenkins jenkins 303 CVE
# openbsd openssh 147 CVE
# openssl openssl 330 CVE
# oracle mysql 1328 CVE
# php php 760 CVE
# postgresql postgresql 209 CVE
# redis redis 46 CVE
# wordpress wordpress 585 CVE