# Note de cadrage · CDC 16 · Prioriser les CVE d'un parc initialement prévu de 50 actifs

Équipe : I6 B12 MALKI KHADIJA BELGHITI WAFAE · Encadrement : Pr. Lalla Amina Charaf · Livrable de la séance 2 (jalon 1) · 2 pages maximum

Le périmètre réalisé a évolué : l'inventaire utilisé dans l'implémentation comprend 60 actifs, au lieu des 50 prévus initialement.

## 1. Objectif
Le système collecte les vulnérabilités publiques (NVD, EPSS, MITRE ATT&CK), les relie à un parc fictif de 60 actifs dans un graphe Neo4j, puis produit un bulletin de priorités où chaque recommandation cite ses sources. On mesure si le score de priorité place les CVE réellement exploitées (CISA KEV) plus haut que le tri par CVSS seul. Les mesures sont la précision@k, le rang des CVE KEV et l'AUC, complétées par le taux de requêtes Cypher correctes (30 questions) et le taux de sources vérifiées (30 recommandations).

## 2. Périmètre
• Inclus : inventaire fictif (60 actifs, logiciels, versions, criticité), graphe Neo4j, agents de corrélation et de rédaction, bulletin de priorités, évaluation contre le tri CVSS.
• Hors périmètre : scan actif d'un réseau, application automatique des correctifs, inventaire réel d'une organisation.
## 3. Architecture
Les trois sources publiques passent par une copie locale avant d’entrer dans le graphe. KEV ne rejoint que l’évaluation, ce qui garde la vérité terrain hors du score.
Flux : sources publiques, copie locale, correspondance logiciel/CPE, graphe (Asset)-[:RUNS]->(Software)<-[:AFFECTS]-(CVE)-[:MAPPED_TO]->(Technique), agent de corrélation, score F6, agent de rédaction, bulletin. Pile : Python, Neo4j 5.26 Community (Docker, versions figées), Ollama (modèle local), LangGraph optionnel.
Frontières de confiance :
• Les données externes (NVD, EPSS, KEV, ATT&CK) sont considérées non fiables : téléchargées une fois, validées à l'import, jamais exécutées.
• Le LLM local ne produit que du texte et du Cypher. Le Cypher passe par un filtre lecture seule et une transaction READ (N6).
• KEV reste hors du graphe et hors du score : seul le module d'évaluation le lit.
• Les secrets sont dans .env, exclu du dépôt (N2). Aucune action à effet réel n'est exécutée.
Score F6 (proposition à valider) : 100 × (0,30 × CVSS/10 + 0,45 × EPSS en échelle log + 0,25 × criticité/5) × facteur d'exposition (1,0 Internet, 0,85 interne). Le score d'une CVE est le maximum sur ses actifs.

## 4. Protocole d'évaluation
• Vérité terrain : les CVE présentes dans KEV. KEV est retiré de tous les signaux de priorisation (graphe, score, prompts).
• Baseline : tri par CVSS seul. EPSS seul sert de comparaison intermédiaire.
• Métriques : précision@10, @20 et @50, rang moyen et médian des CVE KEV, AUC.
• Égalités : le CVSS crée de très nombreux ex aequo, donc départage aléatoire avec graine fixée (42), moyenné sur 200 tirages.
• Autres critères : exactitude d'exécution sur 30 requêtes Cypher de référence (A2), sources vérifiées sur 30 recommandations (A3).
• Menaces à la validité : KEV mesure l'exploitation mondiale et non le risque de notre parc ; EPSS peut être corrélé à KEV ; le parc est fictif.

## 5. Rôles
| Membre | Rôle(s) |
|---|---|
| [ wafae belghiti] | Chef de projet |
| [ khadija malki] | Responsable évaluation |
| [ wafae belghiti] | Responsable infrastructure |
| [ khadija malki] | Responsable rapport |

## 6. Planning jusqu'au jalon 2
|Période|Tâches principales|Résultat attendu|
|---|---|---|
|22-28 nov (sprint 0)|Cadrage, modèle du graphe, inventaire fictif, dépôt Git, collecte NVD, KEV et ATT&CK en copie locale|Note de cadrage validée (jalon 1)|
|30 nov-5 déc (séance 3)|Correspondance CPE, EPSS, import Neo4j, score F6 v1, première requête Cypher, bulletin squelette avec sources|Squelette de bout en bout démontré|
|7-12 déc (séance 4)|Ollama, agent de corrélation, agent de rédaction, scénario de démonstration|MVP en direct : graphe alimenté et première liste de priorités (jalon 2)|
## 7. Risques
| Risque | Parade prévue |
|---|---|
| Limites de débit de l'API NVD | Télécharger une fois, copie locale, clé API gratuite |
| Correspondance logiciel/CPE difficile | Logiciels courants, correspondance documentée |
| Cypher généré incorrect | Réessai avec le message d'erreur, lecture seule, jeu de test séparé |
| Hallucination dans le bulletin | Chiffres et sources issus du graphe, contrôle des nombres (A3) |
| LLM local lent | Modèle plus petit ou API gratuite |
| Membre absent (binôme) | Tâches visibles dans les Issues, relecture croisée |
