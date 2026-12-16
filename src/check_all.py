"""Vérification globale du projet.
  python -m src.check_all --offline   # tests + hygiène du dépôt, sans Neo4j ni LLM
  python -m src.check_all             # + Neo4j, LLM, références Cypher
  python -m src.check_all --demo      # + contrôle avant démonstration
  python -m src.check_all --final     # exigences strictes avant le dépôt (WARN devient FAIL)
Code de sortie 1 s'il y a au moins un FAIL."""
import argparse
import csv
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PASS, WARN, FAIL, SKIP = "PASS", "WARN", "FAIL", "SKIP"

SECRET_PATTERNS = [r"gsk_[A-Za-z0-9]{20,}", r"sk-[A-Za-z0-9_-]{20,}", r"AKIA[0-9A-Z]{16}", r"ghp_[A-Za-z0-9]{30,}"]
# affectations en clair : ignorées dans les .md et .example (exemples de documentation)
ASSIGN_PATTERNS = [r"(?i)neo4j_password[ \t]*=[ \t]*[^\s#]+", r"(?i)api_key[ \t]*=[ \t]*[A-Za-z0-9_-]{12,}"]
PLACEHOLDERS = [r"\[Nom Prénom\]", r"\[à remplir\]", r"\[À REMPLIR", r"\[ \]", r"\?\?\?", r"\[noms?\]"]
LEAK_PATTERNS = [r"kev\.json", r"kev_ids", r"known_exploited", r"cveID"]
SCORING_FILES = ["src/scoring.py", "src/graph.py", "src/writer.py", "src/correlation.py"]


def _run(cmd, root, timeout=900):
    return subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=timeout)


def tracked_files(root):
    root = Path(root)
    if (root / ".git").exists():
        names = [n for n in _run(["git", "ls-files", "-z"], root).stdout.split("\0") if n]
        files = [root / n for n in names]
    else:
        files = [p for p in root.rglob("*") if p.is_file()
                 and not any(part in (".git", ".venv", "__pycache__") for part in p.parts)]
    return [f for f in files if f.is_file() and f.stat().st_size < 2_000_000]


def _text(path):
    try:
        return Path(path).read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return ""




def check_secrets(root):
    root = Path(root)
    hits = []

    for f in tracked_files(root):
        relative = f.relative_to(root)
        content = _text(f)

        # Les motifs de clés API sont recherchés partout.
        for pat in SECRET_PATTERNS:
            if re.search(pat, content):
                hits.append(f"{relative} ({pat[:18]}…)")

        # Les affectations sont contrôlées uniquement dans les
        # fichiers de configuration et de code, pas dans les tests
        # ni dans la documentation.
        is_test = "tests" in relative.parts or f.name.startswith("test_")
        is_documentation = f.suffix.lower() == ".md" or f.name.endswith(".example")

        if not is_test and not is_documentation:
            for pat in ASSIGN_PATTERNS:
                for line in content.splitlines():
                    if re.search(pat, line):
                        # Les variables shell ($PW, ${PW}, etc.)
                        # ne sont pas des secrets codés en dur.
                        if re.search(r"=\s*['\"]?\$[{A-Za-z_]", line):
                            continue

                        if re.search(r"=\s*['\"]?(?:YOUR_|CHANGE_ME|CHANGEME|<)", line, re.I):
                            continue

                        if re.search(pat, line):
                            hits.append(f"{relative} ({pat[:18]}…)")

    env_tracked = (
        (root / ".git").exists()
        and bool(_run(["git", "ls-files", ".env"], root).stdout.strip())
    )

    if env_tracked:
        hits.append(".env est versionné")

    gi = _text(root / ".gitignore")
    if not re.search(r"(?m)^\.env\s*$", gi):
        hits.append(".env absent de .gitignore")

    return (FAIL, "; ".join(hits)) if hits else (
        PASS,
        "aucun secret détecté, .env ignoré"
    )



def check_placeholders(root, strict):
    found = []
    for name in ("README.md", "docs/note_de_cadrage.md", "docs/rapport.md", "data/README.md", "eval/protocole.md"):
        text = _text(Path(root) / name)
        n = sum(len(re.findall(p, text)) for p in PLACEHOLDERS)
        if n:
            found.append(f"{name}: {n}")
    if not found:
        return PASS, "aucun marqueur à remplir"
    return (FAIL if strict else WARN), "marqueurs restants : " + ", ".join(found)


def check_kev_isolation(root):
    bad = []
    for name in SCORING_FILES:
        text = _text(Path(root) / name)
        for pat in LEAK_PATTERNS:
            if re.search(pat, text, re.I):
                bad.append(f"{name} ({pat})")
    cves = Path(root) / "data/processed/cves.json"
    if cves.exists():
        sample = json.loads(cves.read_text(encoding="utf-8"))[:50]
        if any("kev" in " ".join(c.keys()).lower() for c in sample):
            bad.append("data/processed/cves.json contient un champ KEV")
    return (FAIL, "KEV utilisé hors évaluation : " + ", ".join(bad)) if bad else (PASS, "KEV absent du score, du graphe et des prompts")


def check_data(root):
    root = Path(root)
    msgs, status = [], PASS
    inv = root / "data/inventory/inventory.csv"
    if inv.exists():
        n = len({r["asset_id"] for r in csv.DictReader(open(inv, encoding="utf-8"))})
        msgs.append(f"{n} actifs")
        if n < 50:
            status = FAIL
    else:
        status = FAIL
        msgs.append("inventory.csv absent")
    for name in ("eval/questions.json", "eval/questions_test.json"):
        p = root / name
        if not p.exists():
            status, _ = FAIL, msgs.append(f"{name} absent")
            continue
        qs = json.loads(p.read_text(encoding="utf-8"))
        ids = {q["id"] for q in qs}
        forbid = re.compile(r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|CALL|LOAD|FOREACH)\b", re.I)
        ok = len(qs) >= 30 and len(ids) == len(qs) and not any(forbid.search(q["reference_cypher"]) for q in qs)
        msgs.append(f"{name}: {len(qs)} questions" + ("" if ok else " (INVALIDE)"))
        if not ok:
            status = FAIL
    q1 = {q["question"] for q in json.loads((root / "eval/questions.json").read_text(encoding="utf-8"))} if (root / "eval/questions.json").exists() else set()
    q2 = {q["question"] for q in json.loads((root / "eval/questions_test.json").read_text(encoding="utf-8"))} if (root / "eval/questions_test.json").exists() else set()
    if q1 & q2:
        status = FAIL
        msgs.append(f"{len(q1 & q2)} question(s) communes entre jeu pilote et jeu final")
    return status, ", ".join(msgs)


def check_docker(root):
    root = Path(root)
    df, dc = _text(root / "Dockerfile"), _text(root / "docker-compose.yml")
    issues = []
    if "run_all.py" not in df:
        issues.append("le Dockerfile ne lance pas run_all.py")
    if not re.search(r"(?m)^  neo4j:", dc) or not re.search(r"(?m)^  app:", dc):
        issues.append("docker-compose.yml : services neo4j et app attendus")
    if "neo4j:5." not in dc:
        issues.append("image Neo4j non figée")
    env = _text(root / ".env.example")
    for var in ("NEO4J_PASSWORD", "LLM_PROVIDER", "LLM_MODEL", "SEED", "OLLAMA_URL"):
        if var not in env:
            issues.append(f".env.example sans {var}")
    return (FAIL, "; ".join(issues)) if issues else (PASS, "Dockerfile, compose et .env.example cohérents")


def check_runs(root, strict):
    from src.report_results import load_runs
    root = Path(root)
    runs = load_runs(str(root / "eval/runs_log.csv"))
    kinds = {r["kind"] for r in runs}
    missing = [k for k in ("A1", "A2", "A3") if k not in kinds]
    out = []
    bad = FAIL if strict else WARN
    if missing:
        out.append((FAIL, f"runs absents : {missing}"))
    final = [r for r in runs if r["kind"] == "A2" and r["params"].get("run_type") == "final_jeu_neuf"]
    if not final:
        out.append((bad, "mesure A2 finale (jeu neuf) absente"))
    else:
        r = final[-1]
        out.append((PASS if not r["dirty"] else bad, f"A2 final : exactitude {r['metrics'].get('exactitude')}, arbre {'non propre' if r['dirty'] else 'propre'}"))
        try:
            from src.correlation import SYSTEM
            now = hashlib.sha256(SYSTEM.encode("utf-8")).hexdigest()
            if r["params"].get("prompt_sha256") != now:
                out.append((FAIL, "le prompt a changé depuis la mesure A2 finale : refaire la mesure ou annuler le changement"))
            qt = root / "eval/questions_test.json"
            if qt.exists() and r["params"].get("questions_sha256") != hashlib.sha256(qt.read_bytes()).hexdigest():
                out.append((FAIL, "questions_test.json modifié depuis la mesure A2 finale"))
        except Exception as e:
            out.append((WARN, f"comparaison du prompt impossible : {e}"))
    human = [r for r in runs if r["kind"] == "A3" and "taux_sources_confirmees" in r["metrics"]]
    out.append((PASS, f"A3 relecture humaine : taux {human[-1]['metrics']['taux_sources_confirmees']:.3f}") if human
               else (bad, "A3 : relecture humaine non finalisée (aucun taux final)"))
    a1 = [r for r in runs if r["kind"] == "A1"]
    if a1 and a1[-1]["dirty"]:
        out.append((bad, "dernier run A1 fait sur un arbre non propre (non reproductible)"))
    return out


def check_git(root, strict):
    root = Path(root)
    if not (root / ".git").exists():
        return [(WARN, "pas de dépôt Git")]
    out = []
    dirty = _run(["git", "status", "--porcelain"], root).stdout.strip()
    out.append((PASS, "arbre propre") if not dirty else ((FAIL if strict else WARN), f"{len(dirty.splitlines())} fichier(s) non commités"))
    tags = _run(["git", "tag", "--list", "v1.0*"], root).stdout.split()
    out.append((PASS, f"tag de gel : {tags[-1]}") if tags else ((FAIL if strict else WARN), "tag de gel v1.0-gel absent"))
    authors = _run(["git", "shortlog", "-sne", "HEAD"], root).stdout.strip().splitlines()
    out.append((PASS if len(authors) >= 2 else WARN, f"{len(authors)} auteur(s) de commits"))
    return out


def check_report(root, strict):
    text = _text(Path(root) / "docs/rapport.md")
    if not text:
        return (FAIL if strict else WARN), "docs/rapport.md absent"
    words = len(text.split())
    pages = words / 350
    status = PASS if pages >= 20 else (FAIL if strict else WARN)
    return status, f"{words} mots, environ {pages:.0f} pages (cible 20 à 30)"


def check_deliverables(root):
    root = Path(root)
    need = ["docs/note_de_cadrage.md", "eval/protocole.md", "data/inventory/inventory.csv", "output/bulletin.md",
            "README.md", "SPRINT.md", "REGLES_DU_DEPOT.md", "docs/resultats.md"]
    miss = [n for n in need if not (root / n).exists()]
    return (WARN, f"manquants : {miss}") if miss else (PASS, "livrables du sujet présents (vidéo et rapport PDF à déposer à part)")


def online_checks(root, demo):
    out = []
    try:
        from src.graph import read
        c = read("MATCH (a:Asset) WITH count(a) AS a MATCH (c:CVE) WITH a, count(c) AS c "
                 "MATCH (s:Software) RETURN a, c, count(s) AS s")[0]
        fic = read("MATCH (c:CVE) WHERE c.fictive = true RETURN count(c) AS n")[0]["n"]
        cves = Path(root) / "data/processed/cves.json"
        expected = len(json.loads(cves.read_text(encoding="utf-8"))) if cves.exists() else None
        out.append((PASS if c["a"] >= 50 else FAIL, f"graphe : {c['a']} actifs, {c['c']} CVE, {c['s']} logiciels"))
        if expected is not None and expected != c["c"]:
            out.append((WARN, f"{c['c']} CVE dans le graphe mais {expected} dans data/processed : recharger le graphe"))
        out.append((FAIL if fic else PASS, "CVE fictive restée dans le graphe" if fic else "aucune CVE fictive résiduelle"))
        for name in ("eval/questions.json", "eval/questions_test.json"):
            qs = json.loads((Path(root) / name).read_text(encoding="utf-8"))
            errs, empty = [], []
            for q in qs:
                try:
                    if not read(q["reference_cypher"]):
                        empty.append(q["id"])
                except Exception as e:
                    errs.append(f"{q['id']}: {str(e)[:60]}")
            out.append((FAIL, f"{name}: références en erreur {errs}") if errs else
                       ((WARN, f"{name}: références sans résultat {empty}") if empty else (PASS, f"{name}: 30 références exécutables")))
    except Exception as e:
        out.append((FAIL, f"Neo4j inaccessible : {str(e)[:100]}"))
    try:
        from src import llm
        reply = llm.chat([{"role": "user", "content": "Réponds seulement OK"}])
        out.append((PASS, f"LLM {llm.PROVIDER}:{llm.MODEL} répond : {reply.strip()[:30]!r}"))
    except Exception as e:
        out.append((FAIL, f"LLM inaccessible : {str(e)[:100]}"))
    if demo:
        out += demo_checks(root)
    return out


def demo_checks(root):
    out = []
    try:
        from src.correlation import answer
        from src.writer import facts
        top = facts(5)
        out.append((PASS if len(top) == 5 else FAIL, f"bulletin : n°1 {top[0]['cve']} ({top[0]['score']}/100)"))
        runs = sorted((Path(root) / "runs").glob("*_A2.json"))
        good = [d for d in json.loads(runs[-1].read_text(encoding="utf-8"))["metrics"]["par_question"] if d["exact"]][:2] if runs else []
        for d in good:
            r = answer(d["question"])
            out.append((PASS if r["error"] is None else FAIL, f"question de démo « {d['question'][:50]} » : {len(r['rows'])} ligne(s)"))
        if not good:
            out.append((WARN, "aucune question réussie trouvée dans runs/ pour la démo"))
    except Exception as e:
        out.append((FAIL, f"contrôle de démo impossible : {str(e)[:100]}"))
    return out


def run_pytest(root):
    r = _run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], root)
    last = (r.stdout.strip().splitlines() or ["?"])[-1]
    return (PASS if r.returncode == 0 else FAIL), last


def collect(root=ROOT, offline=True, demo=False, strict=False, with_pytest=True):
    res = []
    if with_pytest:
        res.append(("tests unitaires", *run_pytest(root)))
    res.append(("secrets et .env", *check_secrets(root)))
    res.append(("marqueurs à remplir", *check_placeholders(root, strict)))
    res.append(("KEV hors score", *check_kev_isolation(root)))
    res.append(("données et questions", *check_data(root)))
    res.append(("Docker et environnement", *check_docker(root)))
    res += [("runs d'évaluation", s, d) for s, d in check_runs(root, strict)]
    res += [("Git", s, d) for s, d in check_git(root, strict)]
    res.append(("rapport", *check_report(root, strict)))
    res.append(("livrables", *check_deliverables(root)))
    if offline:
        res.append(("Neo4j, LLM, références", SKIP, "--offline"))
    else:
        res += [("en ligne", s, d) for s, d in online_checks(root, demo)]
    return res


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--offline", action="store_true")
    p.add_argument("--demo", action="store_true")
    p.add_argument("--final", action="store_true")
    p.add_argument("--no-pytest", action="store_true")
    a = p.parse_args(argv)
    res = collect(ROOT, offline=a.offline, demo=a.demo, strict=a.final, with_pytest=not a.no_pytest)
    for name, status, detail in res:
        print(f"[{status}] {name} : {detail}")
    n = {s: sum(1 for r in res if r[1] == s) for s in (PASS, WARN, FAIL, SKIP)}
    print(f"\nRésumé : {n[PASS]} PASS, {n[WARN]} WARN, {n[FAIL]} FAIL, {n[SKIP]} SKIP")
    return 1 if n[FAIL] else 0


if __name__ == "__main__":
    sys.exit(main())
