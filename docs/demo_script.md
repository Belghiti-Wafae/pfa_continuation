# Démonstration en direct (5 minutes)

## Avant (15 minutes avant)
1. Docker, Neo4j et Ollama démarrés ; `python -m src.check_all --demo` sans FAIL.
2. Navigateur sur http://localhost:7474 déjà connecté ; terminal en police 18 pt ; `.env` jamais ouvert à l'écran.
3. `output/bulletin.md` déjà généré (plan B si le LLM est lent). Ne jamais lancer `collect` ni `build` en direct.

## Scénario
| Min | Action | Parole |
|---|---|---|
| 0:00 | Neo4j Browser : `MATCH (a:Asset)-[:RUNS]->(s:Software)<-[:AFFECTS]-(c:CVE) RETURN a,s,c LIMIT 25` | « 60 actifs fictifs, leurs logiciels, les CVE qui les touchent. » |
| 1:00 | `answer("Combien d'actifs y a-t-il dans le parc ?")` puis `answer("Quels sont les noms d'hôtes des actifs qui exécutent nginx ?")` (questions déjà réussies : Q01, Q02) | « Le LLM écrit le Cypher, filtré et exécuté en lecture seule. » |
| 2:30 | Ouvrir `output/bulletin.md`, n° 1 | « Score, actifs, justification chiffrée, analyse du LLM, sources. » |
| 3:15 | Cliquer le lien NVD du n° 1 | « Chaque recommandation est vérifiable. » |
| 3:45 | `python -m src.demo_new_cve` | « CVE fictive : elle entre dans le bulletin avec sa justification, puis elle est retirée. » |
| 4:30 | Slide du résultat A1 | « F6 bat le CVSS, EPSS fait mieux, et nous le disons. » |

## Plan B
| Panne | Réaction |
|---|---|
| Neo4j ne répond pas | Captures du graphe et bulletin déjà généré |
| LLM lent ou en erreur | Dire « modèle local lent », montrer un Cypher d'un run enregistré (`runs/`) |
| Cypher généré faux | Le dire : « c'est un de nos échecs ; voici la référence » (analyse d'erreurs) |
| Tout en panne | Lancer la vidéo de secours |

Après la démo : `python -m src.check_all` pour s'assurer qu'aucune CVE fictive ne reste dans le graphe.
