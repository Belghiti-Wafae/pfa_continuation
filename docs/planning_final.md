# Planning jusqu'à la fin du projet

Dates de la séance 5 (14-19 déc.) à la soutenance (4-7 janv.). Les jours de séance sont à adapter. Chaque fiche d'avancement est déposée la veille de la séance. Les changements passent par branche et pull request relue par l'autre membre (REGLES_DU_DEPOT.md).

| Date | À faire | Vérification |
|---|---|---|
| Dim. 13 déc. | Appliquer les patchs, PR, fiche séance 5 | `python -m src.check_all --offline` |
| Lun. 14 déc. | Fixer les seuils A2 et A3 dans `eval/protocole.md` (historique daté). Tester `docker compose up --build` | `python -m src.check_all` |
| Mar. 15 déc. | Exécuter les 60 références dans Neo4j Browser ; corriger les références fausses de `questions_test.json` | `python -m src.check_all` (références exécutables) |
| Mer. 16 déc. | `python -m src.writer --llm` ; relire 5 analyses à la main ; `python -m src.a2_errors` sur le jeu pilote et rédiger l'analyse | `docs/analyse_erreurs_A2.md` |
| Jeu. 17 déc. | `python -m src.demo_new_cve` puis `python -m src.agents_graph --new-cve <vraie CVE>` ; vérifier N3 et N6 | `--demo` |
| Ven. 18 déc. | Dernières corrections de code ; `python -m src.eval_sensitivity` ; passe à blanc complète | `python -m src.check_all` |
| Dim. 20 déc. | Fiche séance 6 | |
| Lun. 21 déc. | Régénérer la feuille A3, la répartir, relire chacun ses lignes | `a3_split split` |
| Mar. 22 déc. | Fusionner, finaliser A3 humain | `--finalize-review` |
| **Mer. 23 déc.** | **Gel** : tout commité, `scripts/freeze.sh`, `git push origin v1.0-gel` | `make check` |
| Mer. 23 déc. | `scripts/final_runs.sh` (A1, sensibilité, A2 final une seule fois, A3) | `docs/resultats.md` |
| Jeu. 24-ven. 25 déc. | Rapport : sections 1 à 7 avec `docs/resultats.md` ; corrections de bugs uniquement | `--final` (rapport) |
| Dim. 27 déc. | Fiche séance 7 | |
| Lun. 28 déc. | Rapport : sections 8 à 10, annexes ; répétition chronométrée n° 1 | |
| Mar. 29 déc. | Relecture croisée du rapport ; répétition n° 2 | |
| Mer. 30 déc. | Vidéo de secours (3 min), voir `docs/video_secours.md` | |
| Jeu. 31 déc. | `scripts/cold_install_test.sh` ; corriger le README | `PASS` |
| Ven. 1er-sam. 2 janv. | Version finale du rapport (PDF), supports, vérification des commits des deux membres | `make check-final` |
| **Dim. 3 janv. 2027** | **Dépôt** : rapport, code (tag), supports, vidéo | `make check-final` sans FAIL |
| 4-7 janv. | Soutenance (15 min + 10 min), voir `docs/soutenance.md` | `--demo` la veille |

Règle du gel : après le 23 décembre, aucune nouvelle fonctionnalité et aucun changement du prompt de l'agent de corrélation. Si le prompt change, la mesure A2 finale doit être refaite (`check_all` le détecte).
