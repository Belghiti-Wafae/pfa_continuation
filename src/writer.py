"""F5 - Agent de rédaction : bulletin de priorités, chaque recommandation cite ses sources.

La ligne **Justification** est factuelle et déterministe (vérifiable par A3).
La ligne **Analyse** est rédigée par le LLM, uniquement à partir des faits, et ses chiffres sont contrôlés (A3).
"""
import argparse
import json
from datetime import date

from src import llm
from src.graph import read
from src.scoring import PAIRS, aggregate, ranked

INFO = """MATCH (c:CVE) WHERE c.id IN $ids OPTIONAL MATCH (c)-[:MAPPED_TO]->(t:Technique)
RETURN c.id AS id, c.cvss AS cvss, c.severity AS sev, c.epss AS epss, c.epss_percentile AS pct,c.fictive AS fictive,
       collect(DISTINCT {id:t.id, name:t.name, url:t.url}) AS techs"""

SYS_ANALYSE = ("Tu es analyste SecOps. Rédige 2 phrases en français sur le risque de cette vulnérabilité pour ce parc. "
               "Utilise UNIQUEMENT les faits fournis. N'invente aucun chiffre, aucune version, aucun correctif. "
               "Ne cite aucune URL.")


def facts(top=20):
    top_l = ranked(aggregate(read(PAIRS)))[:top]
    info = {r["id"]: r for r in read(INFO, ids=[d["cve"] for d in top_l])}
    out = []
    for i, d in enumerate(top_l, 1):
        c = info[d["cve"]]
        out.append(dict(rank=i, cve=d["cve"], score=d["score"], cvss=c["cvss"], severity=c["sev"],
                        epss=c["epss"], pct=c["pct"], n_assets=len(d["assets"]), assets=d["assets"][:5],
                        techs=[t for t in c["techs"] if t["id"]], fictive=c["fictive"]))
    return out


def justification(f):
    a = f["assets"][0]
    return (f"Score {f['score']}/100 : CVSS {f['cvss']}, EPSS {f['epss']*100:.1f} %, {f['n_assets']} actif(s) "
            f"concerné(s), dont {a['hostname']} (criticité {a['criticality']}/5, {a['exposure']}).")


def analysis(f):
    """Deux phrases rédigées par le LLM. En cas d'erreur : None (pas de texte plutôt qu'un texte inventé)."""
    payload = {k: f[k] for k in ("cve", "score", "cvss", "severity", "epss", "n_assets", "assets", "techs")}
    try:
        text = llm.chat([{"role": "system", "content": SYS_ANALYSE},
                         {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}])
    except Exception:
        return None
    return " ".join(text.split()) or None


def render_bulletin(top=20, items=None, with_analysis=False):
    fs = facts(top) if items is None else items
    L = [f"# Bulletin de priorités - {date.today()}", "",
         "> Parc fictif. Aucune action automatique : toute remédiation passe par validation humaine (N6).", ""]
    for f in fs:
        f["justification"] = justification(f)
        if f.get("fictive") is True:
           links = ["[Données de démonstration](../demo/new_cve.json)"]
        else:
            links = [
                f"[NVD](https://nvd.nist.gov/vuln/detail/{f['cve']})",
                f"[EPSS](https://api.first.org/data/v1/epss?cve={f['cve']})"
                 ]

        links += [
             f"[ATT&CK {t['id']}]({t['url']})"
             for t in f["techs"]
        ]

        L += [f"## {f['rank']}. {f['cve']} - {f['score']}/100", f"- CVSS {f['cvss']} | EPSS {f['epss']*100:.1f} %",
              "- Actifs : " + ", ".join(a["hostname"] for a in f["assets"])]

        if f["techs"]:
            L.append("- Techniques ATT&CK (association heuristique, non prouvée par la source) : "
                     + ", ".join(f"{t['id']} {t['name']}" for t in f["techs"]))
        L.append(f"**Justification.** {f['justification']}")
        if f.get("fictive") is True:
            L.append("**Statut : CVE FICTIVE — scénario de démonstration, non réelle et non vérifiable dans NVD/EPSS.**")
        if with_analysis:
            f["analysis"] = analysis(f)
            if f["analysis"]:
                L.append(f"**Analyse (rédigée par LLM, à relire).** {f['analysis']}")
        L += ["**Sources** : " + " · ".join(links), ""]
    return "\n".join(L)


def bulletin(top=20, with_analysis=False, path="output/bulletin.md"):
    fs = facts(top)
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_bulletin(top, fs, with_analysis))
    return fs


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Génère output/bulletin.md")
    p.add_argument("--top", type=int, default=20)
    p.add_argument("--llm", action="store_true", help="ajoute l'analyse rédigée par le LLM")
    a = p.parse_args()
    bulletin(a.top, a.llm)
    print(open("output/bulletin.md", encoding="utf-8").read()[:1500])
