# Résultats (généré par `python -m src.report_results`)

Source unique : `eval/runs_log.csv`. Ne pas modifier ce fichier à la main.

## A1 : classement vs CVSS (2026-12-16T21:52:37+00:00, commit 74fc414)

1027 CVE du parc, 19 dans KEV, 200 tirages (graine 42). KEV : 2026-11-27T18:03:12.5733Z ; EPSS : ['2026-12-04'].

| Méthode | AUC | Précision@10 | @20 | @50 | Rang médian KEV |
|---|---|---|---|---|---|
| CVSS seul (baseline) | 0.9309 | 0.247 | 0.220 | 0.200 | 45.3 |
| EPSS seul | 0.9949 | 0.900 | 0.750 | 0.360 | 11.0 |
| Score F6 | 0.9756 | 0.500 | 0.450 | 0.300 | 25.0 |

Critère de succès du protocole (F6 > CVSS sur AUC et précision@20) : **True**.

## Sensibilité des poids de F6 (2026-12-16T18:53:42+00:00)

| Variante | AUC | Précision@20 | Rang médian KEV |
|---|---|---|---|
| base 0.30/0.45/0.25 | 0.9756 | 0.450 | 25.0 |
| EPSS +0.10 | 0.9753 | 0.450 | 26.0 |
| criticité -0.10 | 0.9795 | 0.500 | 20.0 |
| criticité +0.10 | 0.9587 | 0.350 | 28.0 |
| sans criticité | 0.9823 | 0.450 | 21.0 |

## A2 : requêtes Cypher

| Date | Modèle | Type de run | Jeu | Exécutées | Exactes | Arbre |
|---|---|---|---|---|---|---|
| 2026-12-06T16:48:33+00:00 | ollama:qwen2.5-coder:3b | non renseigné | eval/questions.json | 0.967 | 0.467 | non propre |
| 2026-12-06T17:02:43+00:00 | ollama:qwen2.5-coder:3b | itératif sur jeu pilote | eval/questions.json | 1.000 | 0.433 | non propre |
| 2026-12-06T17:23:11+00:00 | ollama:qwen2.5-coder:3b | itératif sur jeu pilote | eval/questions.json | 1.000 | 0.433 | non propre |
| 2026-12-06T17:53:19+00:00 | ollama:qwen2.5-coder:7b | itératif sur jeu pilote | eval/questions.json | 0.967 | 0.600 | non propre |
| 2026-12-06T18:13:37+00:00 | ollama:qwen2.5-coder:7b | itératif sur jeu pilote | eval/questions.json | 0.967 | 0.633 | non propre |
| 2026-12-06T18:28:16+00:00 | ollama:qwen2.5-coder:7b | itératif sur jeu pilote | eval/questions.json | 1.000 | 0.633 | non propre |
| 2026-12-06T18:48:47+00:00 | ollama:qwen2.5-coder:7b | itératif sur jeu pilote | eval/questions.json | 1.000 | 0.733 | non propre |
| 2026-12-06T19:02:42+00:00 | ollama:qwen2.5-coder:7b | itératif sur jeu pilote | eval/questions.json | 1.000 | 0.800 | non propre |
| 2026-12-16T22:04:48+00:00 | groq:openai/gpt-oss-120b | final | eval/questions_test.json | 1.000 | 0.933 | propre |
| 2026-12-16T22:16:59+00:00 | groq:openai/gpt-oss-120b | final_jeu_neuf | eval/questions_test.json | 1.000 | 1.000 | propre |

Mesure finale (jeu neuf) : **1.000** exactes. Les runs « itératif sur jeu pilote » ne sont pas des mesures indépendantes.

## A3 : sources du bulletin

- Pré-contrôle automatique (2026-12-16T22:19:22+00:00) : 30/30 conformes. Il ne prouve pas que les sources soutiennent les affirmations.
- **Relecture humaine** (2026-12-20T09:36:32+00:00) : 22 confirmées, 4 incorrectes, 4 non vérifiables => taux confirmé **0.733**.
