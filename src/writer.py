from datetime import date
from src.graph import read
from src.scoring import PAIRS, aggregate, ranked

INFO = """MATCH (c:CVE) WHERE c.id IN $ids OPTIONAL MATCH (c)-[:MAPPED_TO]->(t:Technique)
RETURN c.id AS id, c.cvss AS cvss, c.severity AS sev, c.epss AS epss, c.epss_percentile AS pct,
       collect(DISTINCT {id:t.id, name:t.name, url:t.url}) AS techs"""

def facts(top=20):
    top_l = ranked(aggregate(read(PAIRS)))[:top]
    info = {r["id"]: r for r in read(INFO, ids=[d["cve"] for d in top_l])}
    out = []
    for i, d in enumerate(top_l, 1):
        c = info[d["cve"]]
        out.append(dict(rank=i, cve=d["cve"], score=d["score"], cvss=c["cvss"], severity=c["sev"],
                        epss=c["epss"], pct=c["pct"], n_assets=len(d["assets"]), assets=d["assets"][:5],
                        techs=[t for t in c["techs"] if t["id"]]))
    return out

def justification(f):
    a = f["assets"][0]
    return (f"Score {f['score']}/100 : CVSS {f['cvss']}, EPSS {f['epss']*100:.1f} %, {f['n_assets']} actif(s) "
            f"concerné(s), dont {a['hostname']} (criticité {a['criticality']}/5, {a['exposure']}).")

def render_bulletin(top=20, items=None):
    fs = facts(top) if items is None else items
    L = [f"# Bulletin de priorités - {date.today()}", "",
         "> Parc fictif. Aucune action automatique : toute remédiation passe par validation humaine (N6).", ""]
    for f in fs:
        f["justification"] = justification(f)
        links = [f"[NVD](https://nvd.nist.gov/vuln/detail/{f['cve']})",
                 f"[EPSS](https://api.first.org/data/v1/epss?cve={f['cve']})"] + \
                [f"[ATT&CK {t['id']}]({t['url']})" for t in f["techs"]]
        L += [f"## {f['rank']}. {f['cve']} - {f['score']}/100", f"- CVSS {f['cvss']} | EPSS {f['epss']*100:.1f} %",
              f"- Actifs : " + ", ".join(a["hostname"] for a in f["assets"]),
              f"**Justification.** {f['justification']}", "**Sources** : " + " · ".join(links), ""]
    return "\n".join(L)

def bulletin(top=20):
    fs = facts(top)
    open("output/bulletin.md", "w", encoding="utf-8").write(render_bulletin(top, fs))
    return fs

if __name__ == "__main__":
    bulletin(); print(open("output/bulletin.md", encoding="utf-8").read()[:1500])

import json
from src import llm
SYS = ("Tu es analyste SecOps. Rédige 2 phrases en français justifiant la priorité de cette vulnérabilité pour "
       "ce parc. Utilise UNIQUEMENT les faits fournis. N'invente aucun chiffre, aucune version, aucun correctif.")
def justification_llm(f):
    payload = {k: f[k] for k in ("cve", "score", "cvss", "severity", "epss", "n_assets", "assets", "techs")}
    return llm.chat([{"role": "system", "content": SYS}, {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}]).strip()




# python -m src.writer
# # Bulletin de priorités - 2026-11-29

# > Parc fictif. Aucune action automatique : toute remédiation passe par validation humaine (N6).

# ## 1. CVE-2024-4577 - 98.89/100
# - CVSS 9.8 | EPSS 94.8 %
# - Actifs : web-prod-033, web-prod-025, cms-prod-015, web-staging-057, web-dev-041
# **Justification.** Score 98.89/100 : CVSS 9.8, EPSS 94.8 %, 6 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
# **Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-4577) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2024-4577)

# ## 2. CVE-2021-3711 - 98.23/100
# - CVSS 9.8 | EPSS 88.6 %
# - Actifs : web-prod-033, web-prod-025, web-prod-017, app-prod-034, ci-prod-021
# **Justification.** Score 98.23/100 : CVSS 9.8, EPSS 88.6 %, 9 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
# **Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-3711) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2021-3711) · [ATT&CK T1499](https://attack.mitre.org/techniques/T1499)

# ## 3. CVE-2026-123158 - 93.24/100
# - CVSS 8.1 | EPSS 89.6 %
# - Actifs : web-prod-033, web-prod-025, cms-prod-007, web-prod-009, cms-prod-015
# **Justification.** Score 93.24/100 : CVSS 8.1, EPSS 89.6 %, 60 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
# **Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-123158) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2026-123158) · [ATT&CK T1190](https://attack.mitre.org/techniques/T1190) · [ATT&CK T1078](https://attack.mitre.org/te