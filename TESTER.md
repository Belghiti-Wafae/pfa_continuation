# Tout tester d'un coup

Depuis la racine du dépôt, environnement virtuel activé, `.env` rempli.

| Moment | Commande | Ce qui est vérifié |
|---|---|---|
| À tout moment, sans Neo4j ni LLM | `python -m src.check_all --offline` | tests, secrets et `.env`, KEV hors score, données, Docker, runs, Git, rapport |
| Avec Neo4j et Ollama démarrés | `python -m src.check_all` | + graphe (60 actifs, CVE, aucune CVE fictive restée), LLM, 60 requêtes de référence exécutables |
| Veille de la démo | `python -m src.check_all --demo` | + bulletin n° 1 et 2 questions de démo déjà réussies |
| Avant le dépôt | `python -m src.check_all --final` | tout en mode strict : plus aucun marqueur à remplir, tag de gel, A2 final, A3 humain, rapport de 20 pages |

Équivalents : `scripts/test_all.sh [offline|full|demo|final]` ou `make check`, `make check-full`, `make check-demo`, `make check-final`.

Code de sortie : 0 s'il n'y a aucun FAIL, 1 sinon. Les WARN sont des rappels, ils deviennent FAIL avec `--final`.

## Une commande par tâche

| Tâche | Commande |
|---|---|
| Pipeline complet (une commande) | `docker compose up --build` ou `python run_all.py` |
| Tests unitaires seuls | `python -m pytest -q` |
| Bulletin avec analyse LLM | `python -m src.writer --llm` |
| Question à l'agent de corrélation | `python -c "from src.correlation import answer; print(answer('Quels actifs exécutent nginx ?'))"` |
| Agent de collecte puis bulletin (LangGraph) | `python -m src.agents_graph --new-cve CVE-AAAA-NNNN` |
| A4, CVE fictive (retirée à la fin) | `python -m src.demo_new_cve` |
| A1 puis sensibilité des poids | `python -m src.eval_a1 && python -m src.eval_sensitivity` |
| A2 sur le jeu pilote | `python -m src.eval_a2` |
| A2 final (jeu neuf, un seul run, après le gel) | `A2_QUESTIONS=eval/questions_test.json A2_RUN_TYPE=final_jeu_neuf python -m src.eval_a2` |
| Analyse d'erreurs A2 | `python -m src.a2_errors` (ou `--questions eval/questions_test.json`) |
| A3 : feuille de relecture | `A3_WITH_ANALYSIS=1 python -m src.eval_a3` |
| A3 : répartir entre relecteurs | `python -m src.a3_split split eval/a3_review_<date>.csv "Wafae Belghiti" "Khadija Malki"` |
| A3 : fusionner puis finaliser | `python -m src.a3_split merge eval/a3_review_<date>.csv <parties>` puis `python -m src.eval_a3 --finalize-review eval/a3_review_<date>.csv` |
| Tableaux de résultats du rapport | `python -m src.report_results` (écrit `docs/resultats.md`) |
| Gel (tag `v1.0-gel`) | `scripts/freeze.sh` |
| Mesures finales (après le gel) | `scripts/final_runs.sh` |
| Test d'installation à froid | `scripts/cold_install_test.sh <url-du-depot> <branche>` |
