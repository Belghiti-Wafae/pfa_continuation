# CDC 16 · Prioriser les CVE d'un parc initialement prévu de 50 actifs : graphe Neo4j et agents

Projet encadré S9 · EMSI · 2026/2027 · Binôme I6-B12
Encadrement : Pr. Lalla Amina Charaf

## Équipe et rôles

| Membre | Rôle(s) |
|---|---|
| Wafae Belghiti | Chef de projet, responsable infrastructure |
| Khadija Malki | Responsable évaluation, responsable rapport |

## Organisation du travail

- Tableau du sprint : voir [`SPRINT.md`](SPRINT.md) (GitHub Projects, un sprint par semaine).
- Règles du dépôt : voir [`REGLES_DU_DEPOT.md`](REGLES_DU_DEPOT.md).
- Tâches et blocages : onglet *Issues*, modèles « Tâche de sprint » et « Point de blocage ».

## Objectif

Le système collecte les CVE publiques (NVD), leur probabilité d'exploitation (EPSS) et les techniques ATT&CK, les relie à un parc fictif de 60 actifs dans un graphe Neo4j, puis produit un bulletin de priorités où chaque recommandation cite ses sources. On mesure si ce classement place les CVE réellement exploitées (CISA KEV) plus haut que le tri par CVSS seul : précision@10/20/50, rang des CVE KEV, AUC.

## Architecture

Détail : [`docs/note_de_cadrage.md`](docs/note_de_cadrage.md).

```
NVD, EPSS, ATT&CK -> copie locale (data/raw) -> correspondance CPE + mapping ATT&CK (data/processed)
                                                        |
Inventaire fictif (CSV) --------------------------> Graphe Neo4j
                                                        |
 Agent de collecte (CVE par identifiant) -> Agent de corrélation (question -> Cypher, lecture seule)
                                          -> Score F6 -> Agent de rédaction -> bulletin

CISA KEV -> évaluation uniquement (vérité terrain). Jamais dans le graphe, ni dans le score, ni dans les prompts.
```

Graphe : `(Asset)-[:RUNS]->(Software)<-[:AFFECTS]-(CVE)-[:MAPPED_TO]->(Technique)`.
Orchestration des agents : LangGraph (`src/agents_graph.py`).

## Installation (une seule commande)

Prérequis : Docker, et Ollama lancé sur la machine hôte avec le modèle `qwen2.5-coder:7b` (`ollama pull qwen2.5-coder:7b`).

```bash
cp .env.example .env      # puis compléter .env (NEO4J_PASSWORD, 8 caractères minimum), jamais commité
docker compose up --build
```

La commande démarre Neo4j (version figée), puis exécute `run_all.py` : inventaire, collecte NVD/KEV/ATT&CK (longue la première fois : `data/raw/` n'est pas versionné ; une clé `NVD_API_KEY` gratuite accélère), préparation, graphe, évaluation A1 et bulletin. Résultats dans `output/`, mesures dans `eval/runs_log.csv`. Navigateur Neo4j : http://localhost:7474.

Modèle de langage utilisé : Ollama, `qwen2.5-coder:7b` (température 0, graine 42). Une API gratuite compatible OpenAI est possible (voir `.env.example`) ; le modèle utilisé est consigné à chaque mesure.

Sans Docker : `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt`, `docker compose up -d neo4j`, puis `python run_all.py`.

## Utilisation

```bash
python -m src.writer --llm                            # bulletin avec analyse rédigée par le LLM
python -m src.agents_graph --new-cve CVE-AAAA-NNNN    # agent de collecte + bulletin (LangGraph)
python -m src.demo_new_cve                            # A4 : CVE fictive ajoutée puis retirée, bulletin avant/après
python -c "from src.correlation import answer; print(answer('Quels actifs exécutent nginx ?'))"
```

## Reproduire l'évaluation

```bash
python -m src.eval_a1 && python -m src.eval_sensitivity     # A1 et sensibilité des poids
A2_QUESTIONS=eval/questions_test.json A2_RUN_TYPE=final_jeu_neuf python -m src.eval_a2   # A2, jeu final
python -m src.eval_a3                                        # A3 : pré-contrôle + feuille de relecture humaine
python -m src.eval_a3 --finalize-review eval/a3_review_<date>.csv   # après relecture humaine
```

Le protocole est décrit dans `eval/protocole.md`. Chaque exécution est notée dans `eval/runs_log.csv`.

## Résultats

A1 : 1 027 CVE du parc, dont 19 dans KEV (copies de données du 4 décembre 2026), 200 tirages pour les égalités.

| Système | Métrique | Valeur | Jeu de test |
|---|---|---|---|
| Baseline : CVSS seul | AUC / précision@20 | 0,931 / 0,220 | CVE du parc, KEV = vérité terrain |
| EPSS seul | AUC / précision@20 | 0,995 / 0,750 | idem |
| Notre système : score F6 | AUC / précision@20 | 0,976 / 0,450 | idem |
| Agent de corrélation (A2) | Exactitude Cypher | 80 % (24/30), **pilote** | `eval/questions.json` (réglage) |
| Agent de corrélation (A2) | Exactitude Cypher | **100 % (30/30)** | `eval/questions_test.json` (jeu neuf) |
| Sources du bulletin (A3) | Taux confirmé par relecture humaine | **73,3 % (22/30)** | 30 recommandations |

F6 dépasse le CVSS seul (critère du protocole atteint), mais EPSS seul fait mieux sur KEV. Les 80 % d'A2 viennent du jeu qui a servi à régler le prompt : ce n'est pas une mesure indépendante.

## Limites, sécurité et éthique

- **Ce que le système ne fait pas** : pas de scan, pas de correctif automatique, pas d'inventaire réel. Toute remédiation reste soumise à validation humaine (N6).
- **Données** : publiques (NVD, EPSS, KEV, ATT&CK) ou fictives (inventaire). Aucune donnée personnelle (N3). Origines : `data/README.md`.
- **Secrets** : uniquement dans `.env`, exclu du dépôt (N2).
- **Cypher généré** : filtre de mots interdits et transaction en lecture seule.
- **Validité de la mesure** : KEV mesure l'exploitation mondiale, pas le risque de ce parc ; EPSS peut être corrélé à KEV ; le parc est fictif ; seulement 19 CVE KEV.
- **Heuristiques** : le lien CVE vers ATT&CK repose sur des mots-clés et des CWE (7 techniques) ; la correspondance CPE ignore la logique AND et les pré-versions.
- **Analyse rédigée par LLM** : séparée de la justification factuelle, ses chiffres sont contrôlés (A3) mais elle reste à relire.
- **Modèles** : Qwen 2.5 Coder 3B/7B pour les essais pilotes A2 ; `openai/gpt-oss-120b` via Groq pour la mesure finale A2.
