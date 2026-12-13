# Soutenance : 15 minutes + 10 minutes de questions

## Découpage
Problème (2 min) · architecture et graphe (3) · démonstration (5) · résultats A1/A2/A3 (3) · limites (2).

## Questions probables et réponses courtes
| Question | Réponse |
|---|---|
| Pourquoi KEV comme vérité terrain ? | Catalogue public de vulnérabilités réellement exploitées. Il est retiré de tous les signaux (graphe, score, prompts) et un test le vérifie. |
| Pourquoi EPSS seul bat F6 ? | KEV mesure l'exploitation mondiale ; la criticité de nos actifs ne peut pas l'améliorer. EPSS est lui-même construit sur des données d'exploitation. Nous avons rapporté cet écart au lieu de régler les poids sur KEV. |
| Les poids de F6 sont-ils arbitraires ? | Ce sont des choix documentés ; une analyse de sensibilité montre leur effet. Ils ne sont pas optimisés sur KEV. |
| 19 positives suffisent-elles ? | Non pour des conclusions fines : nous rapportons les effectifs, 200 tirages pour les égalités, et nous ne sur-interprétons pas les petits écarts. |
| Que se passe-t-il si le Cypher généré est faux ? | Garde-fou lecture seule, trois essais avec retour d'erreur ; l'exactitude mesurée est de [À REMPLIR : A2 final]. Les échecs sont analysés (docs/analyse_erreurs_A2.md). |
| Le LLM peut-il halluciner dans le bulletin ? | Les chiffres et les sources viennent du graphe ; l'analyse du LLM est séparée, ses nombres sont contrôlés (A3) et elle est signalée « à relire ». |
| A2 est-elle une mesure indépendante ? | Le jeu pilote a servi au réglage du prompt : c'est annoncé. La mesure finale porte sur 30 questions neuves, prompt gelé. |
| Le lien CVE vers ATT&CK est-il fiable ? | Non, c'est une heuristique (mots-clés, CWE, 7 techniques) ; nous le disons et ne le comptons pas comme source confirmée. |
| Peut-on reproduire vos résultats ? | `docker compose up --build`, graine 42, copie locale des données, journal `eval/runs_log.csv` avec commit et modèle. Le modèle hébergé ou local peut varier : même modèle pour toutes les mesures. |
| Quelles données personnelles ? | Aucune : sources publiques et inventaire fictif. |
| Que fait le système sans validation humaine ? | Rien : aucune remédiation automatique. |
