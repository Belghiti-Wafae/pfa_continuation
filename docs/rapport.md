# Prioriser les CVE d'un parc de 60 actifs : graphe Neo4j et agents NVD, EPSS et ATT&CK, comparés au tri par CVSS

Projet encadré S9 · EMSI · Filière IA & Data · 2026/2027 · Encadrante : Pr. Lalla Amina Charaf
Binôme I6-B12 : Wafae Belghiti, Khadija Malki

> Brouillon structuré. Les passages `[À REMPLIR : ...]` attendent les mesures finales (voir `docs/resultats.md`, généré par `python -m src.report_results`). Ajouter figures et captures : cible 20 à 30 pages. `python -m src.check_all --final` signale les marqueurs restants.

## 1. Contexte et problématique

Chaque jour, des dizaines de nouvelles vulnérabilités (CVE) sont publiées. Une équipe de sécurité ne peut pas toutes les corriger et les trie souvent par score CVSS. Or le CVSS mesure la gravité théorique d'une faille, pas le risque réel pour un parc donné : il ignore la probabilité d'exploitation, la criticité métier de la machine concernée et son exposition.

Ce projet construit un système qui collecte les vulnérabilités publiques, les relie à un parc fictif de 60 actifs dans un graphe, et produit un bulletin de priorités où chaque recommandation cite ses sources. Sa valeur est mesurée en le comparant au tri par CVSS seul, avec le catalogue CISA KEV (vulnérabilités réellement exploitées) comme vérité terrain.

Objectifs : collecter NVD, EPSS et MITRE ATT&CK ; modéliser parc et vulnérabilités dans Neo4j ; construire des agents de collecte, de corrélation et de rédaction ; comparer la priorisation au tri CVSS. Hors périmètre : scan actif, application automatique de correctifs, inventaire réel. Toute action à effet réel est simulée ou soumise à validation humaine (N6).

## 2. Données et sources

| Source | Contenu | Utilisation | Copie locale |
|---|---|---|---|
| NVD (API 2.0) | CVE, descriptions, CVSS, CWE, configurations CPE | graphe, score | 14 produits, 4 571 CVE collectées, 1 027 retenues |
| EPSS (FIRST) | probabilité d'exploitation et percentile | score | 1 027 scores, date 2026-12-04 |
| MITRE ATT&CK (STIX) | tactiques et techniques | liens CVE vers techniques | 7 techniques retenues |
| CISA KEV | CVE exploitées | vérité terrain de l'évaluation uniquement | copie du 2026-12-04 |

Parade au rate limit NVD : télécharger une fois et travailler sur une copie locale (`data/raw/`, non versionnée). Les dates des copies sont consignées dans le journal des exécutions (N5). KEV est retiré de tous les signaux de priorisation : il n'est ni dans le graphe, ni dans le score, ni dans les prompts, et `src/check_all.py` vérifie cette isolation.

## 3. Architecture

[À REMPLIR : insérer le schéma d'architecture de `docs/note_de_cadrage.md`.]

Chaîne : collecte (copie locale), préparation (correspondance logiciel/CPE, EPSS, mapping ATT&CK), graphe Neo4j, agents, bulletin, évaluation. Modèle du graphe : `(Asset)-[:RUNS]->(Software)<-[:AFFECTS]-(CVE)-[:MAPPED_TO]->(Technique)`.

| Nœud | Propriétés |
|---|---|
| Asset | id, hostname, role, environment (prod, staging, dev), exposure (internet, internal), criticality (1 à 5) |
| Software | key (vendor:product:version), vendor, product, version, cpe |
| CVE | id, cvss, severity, epss, epss_percentile, published, description, cwe, url |
| Technique | id, name, tactic, url |

Frontières de confiance : les données externes (NVD, EPSS, KEV, ATT&CK) sont considérées non fiables, téléchargées une fois et jamais exécutées ; le LLM ne produit que du texte et du Cypher ; le Cypher généré passe par un filtre de mots interdits puis s'exécute dans une transaction en lecture seule ; les secrets restent dans `.env`, exclu du dépôt (N2).

Reproductibilité (N1) : `docker compose up --build` (Neo4j en version figée), graine 42, versions Python figées, copie locale des données. Coût nul (N4) : modèle local via Ollama (`qwen2.5-coder:7b`, température 0).
### A4 — Démonstration de l'intégration d'une nouvelle CVE

Le module `src/demo_new_cve.py` permet de simuler l'arrivée d'une nouvelle vulnérabilité dans le parc. Pour cette démonstration, une CVE fictive (`CVE-2026-99999`) est ajoutée temporairement au graphe Neo4j. Elle est associée aux logiciels correspondant au produit ciblé et à la technique ATT&CK T1190.

Le système recalcule ensuite les priorités et génère deux bulletins : un état initial (`bulletin_avant.md`) et un état après insertion (`bulletin_apres.md`). Dans le scénario réalisé, la CVE fictive apparaît en troisième position, avec un score de 98,59/100. Le bulletin indique explicitement son caractère fictif et renvoie vers le fichier de démonstration plutôt que vers une source NVD ou EPSS.

Par défaut, le module supprime la CVE fictive et ses relations à la fin de l'exécution, afin de préserver les données du graphe utilisées par les autres évaluations. L'option `--keep` permet de conserver cette entrée pour des tests spécifiques.

Cette démonstration vérifie le fonctionnement de la chaîne d'intégration et de priorisation sur un nouvel enregistrement. Elle ne constitue pas une validation d'une vulnérabilité réelle, ni une preuve de l'applicabilité d'une CVE à un environnement réel.
## 5. Les agents

**Agent de collecte** (`src/ingest_cve.py`) : va chercher une CVE par identifiant dans NVD, vérifie si elle touche un logiciel du parc (même comparateur de versions), récupère son EPSS, l'associe à ATT&CK et la charge dans le graphe. Il refuse une CVE introuvable ou sans effet sur le parc.

**Agent de corrélation** (`src/correlation.py`) : traduit une question en français en requête Cypher. Le prompt contient le schéma, les valeurs possibles, des règles précises (directions des relations, `DISTINCT`, colonnes demandées) et deux exemples. Garde-fous : filtre de mots interdits (CREATE, MERGE, DELETE, SET, CALL…) puis transaction en lecture seule ; en cas d'erreur, le message est renvoyé au modèle pour correction, trois essais au maximum.

**Agent de rédaction** (`src/writer.py`) : produit le bulletin. Chaque entrée contient une justification chiffrée déterministe (score, CVSS, EPSS, nombre d'actifs, actif le plus critique), des liens vers NVD, EPSS et, le cas échéant, ATT&CK, et une analyse de deux phrases rédigée par le LLM à partir des seuls faits. L'analyse est signalée « à relire » et ses nombres sont contrôlés par A3.

**Orchestration** (`src/agents_graph.py`, LangGraph) : collecte, corrélation, rédaction, vérification.

## 6. Score de priorité F6
Le score de priorité d'une CVE pour un actif est calculé comme suit :

\[
Score(CVE, actif) =
100 \times
(0,30 \times CVSS/10
+ 0,45 \times EPSS_{log}
+ 0,25 \times criticité/5)
\times facteur\_exposition
\]

avec :

- \(EPSS_{log} = \min(1, \log_{10}(1 + 99 \times EPSS)/2)\) ;
- le facteur d'exposition vaut 1,0 pour un actif exposé à Internet et 0,85 sinon ;
- la criticité est normalisée sur une échelle de 1 à 5 ;
- le score d'une CVE est le maximum de ses scores sur les actifs concernés.

Les poids sont des choix documentés et non des paramètres optimisés
sur le catalogue KEV.
| Variante | Poids CVSS | Poids EPSS | Poids criticité | AUC | Précision@20 | Rang médian KEV |
|---|---:|---:|---:|---:|---:|---:|
| Base | 0,30 | 0,45 | 0,25 | 0,9756 | 45 % | 25 |
| EPSS + 0,10 | 0,20 | 0,55 | 0,25 | 0,9753 | 45 % | 26 |
| Criticité - 0,10 | 0,30 | 0,55 | 0,15 | 0,9795 | 50 % | 20 |
| Criticité + 0,10 | 0,30 | 0,35 | 0,35 | 0,9587 | 35 % | 28 |
| Sans criticité | 0,40 | 0,60 | 0,00 | 0,9823 | 45 % | 21 |

La sensibilité montre que les résultats dépendent des poids choisis.
Une augmentation du poids de la criticité dégrade les métriques
sur cette vérité terrain, tandis que sa réduction améliore légèrement
l'AUC et la précision@20. La variante sans criticité obtient
la meilleure AUC, mais pas la meilleure précision@20.

Ces résultats sont descriptifs. Les poids initiaux sont conservés
afin d'éviter une optimisation a posteriori sur le jeu KEV.

## 7. Évaluation

### 7.1 Protocole
Fixé avant le développement (`eval/protocole.md`) : vérité terrain KEV, baseline CVSS seul, métriques (précision@10/20/50, rang moyen et médian des CVE KEV, AUC), égalités départagées au hasard avec graine fixée et moyennées sur 200 tirages. Chaque exécution est consignée dans `eval/runs_log.csv` (date, commit, modèle, paramètres).

### 7.2 A1 : comparaison au tri CVSS
Le run final a été réalisé le 16 décembre 2026 sur le commit `74fc414`,
avec 1 027 CVE, dont 19 présentes dans le catalogue CISA KEV.
Les égalités de scores ont été départagées sur 200 tirages avec la
graine 42.

| Méthode | AUC | Précision@10 | Précision@20 | Précision@50 | Rang médian KEV |
|---|---:|---:|---:|---:|---:|
| CVSS seul | 0,9309 | 24,7 % | 22,0 % | 20,0 % | 45,3 |
| EPSS seul | 0,9949 | 90,0 % | 75,0 % | 36,0 % | 11 |
| F6 | 0,9756 | 50,0 % | 45,0 % | 30,0 % | 25 |

Le critère de succès défini pour F6 est satisfait : F6 dépasse
la baseline CVSS sur l'AUC et la précision@20. Cependant, EPSS seul
obtient les meilleurs résultats sur ces métriques. F6 apporte donc
une amélioration par rapport au classement CVSS seul, mais les résultats
ne permettent pas de conclure à sa supériorité sur EPSS.

Cette comparaison doit être interprétée avec prudence : les 19 CVE KEV
constituent un échantillon positif limité et KEV mesure l'exploitation
connue à l'échelle mondiale, non le risque réel propre à notre parc.


### 7.3 A2 : génération des requêtes Cypher

La phase de développement a commencé le 6 décembre 2026 avec
le jeu pilote `eval/questions.json`, composé de 30 questions.
Les premiers essais avec Qwen 2.5 Coder 3B ont obtenu une exactitude
de 43,3 %. Le passage à Qwen 2.5 Coder 7B a progressivement amélioré
le résultat jusqu'à 80 %.

Ces essais étaient itératifs : le prompt et certaines formulations
ont été ajustés entre les exécutions. Ils servent à documenter
la progression du système, mais ne constituent pas une mesure
indépendante.

La mesure finale a été réalisée le 16 décembre 2026 avec
`openai/gpt-oss-120b`, via Groq, sur un jeu neuf de 30 questions
(`eval/questions_test.json`). Le run final atteint 100 % d'exécution
et 100 % d'exactitude, soit 30 réponses conformes aux références.
Une question a nécessité deux tentatives ; les 29 autres ont été
résolues en une tentative.

L'empreinte SHA-256 du jeu de questions et celle du prompt sont
enregistrées dans le fichier de résultats afin de permettre
la vérification de l'intégrité des données évaluées.

Un premier run sur ce jeu neuf avait obtenu 93,3 % d'exactitude.
Le résultat final de 100 % correspond au run identifié
`final_jeu_neuf`. Il faut distinguer ces deux exécutions dans
l'historique.

Le protocole ne définissant pas de seuil numérique avant la mesure,
nous présentons ces résultats comme des observations expérimentales
et non comme la validation d'un seuil préétabli. L'exactitude obtenue
reste limitée au jeu de 30 questions et au modèle évalué.

### 7.4 A3 : vérification des sources du bulletin

L'évaluation A3 porte sur un échantillon de 30 recommandations
sélectionnées parmi les 50 premières du bulletin, avec la graine 42.

Le pré-contrôle automatique du 16 décembre 2026 a déclaré conformes
les 30 recommandations. Il vérifie la cohérence entre les valeurs
du bulletin et celles du graphe : identifiant CVE, score, CVSS,
EPSS, actifs concernés, justification, nombres et liens.

Toutefois, ce contrôle vérifie principalement la cohérence technique
des informations avec les données internes. Il ne garantit pas que
les pages externes citées confirment réellement l'applicabilité
de la vulnérabilité ou toutes les affirmations du texte.

La revue humaine de cet échantillon, finalisée le 20 décembre 2026,
a donné les résultats suivants :

| Statut | Nombre | Part |
|---|---:|---:|
| Confirmées | 22 | 73,3 % |
| Incorrectes | 4 | 13,3 % |
| Non vérifiables | 4 | 13,3 % |
| Total | 30 | 100 % |

Le taux de sources confirmées est donc de 73,3 % (22/30).
Ce taux décrit uniquement l'échantillon examiné. Il ne doit pas
être interprété comme une précision générale du système.

Les associations CVE vers ATT&CK restent heuristiques et doivent
être distinguées des correspondances confirmées par une source
officielle.

### 7.5 A4 : nouvelle CVE
Une CVE fictive (`demo/new_cve.json`, supprimée après usage) ou une CVE réelle ingérée par identifiant apparaît dans le bulletin avec sa justification : [À REMPLIR : capture avant/après].

## 8. Sécurité, gouvernance et éthique

- **N2** : aucun secret dans le dépôt, `.env` ignoré, contrôle automatique des motifs de clés.
- **N3** : données publiques ou fictives uniquement.
- **N6** : aucune remédiation automatique ; le Cypher généré est filtré et exécuté en lecture seule ; l'analyse du LLM est signalée à relire.
- **Risques d'un système de priorisation automatique** : un classement trop confiant peut faire négliger une CVE hors du haut de liste ; un LLM peut produire une requête ou un texte faux. Parades : sources citées, contrôle des chiffres, validation humaine, limites affichées dans chaque bulletin.
- **Modèles** : Qwen 2.5 Coder 3B et 7B ont servi aux essais itératifs sur le jeu pilote A2. La mesure finale A2 a utilisé `openai/gpt-oss-120b` via Groq. Les résultats sont donc propres aux modèles et configurations indiqués dans chaque exécution.

## 9. Limites

- KEV mesure l'exploitation mondiale, pas le risque de ce parc ; la criticité des actifs ne peut pas être validée par KEV.
- EPSS peut être corrélé à KEV (données d'exploitation observées) ; l'écart EPSS contre F6 doit être lu avec cette réserve.
- Parc fictif ; logiciels choisis pour leur correspondance CPE simple, donc des produits très étudiés.
- Seulement 19 CVE KEV : les petits écarts ne sont pas significatifs.
- Lien CVE vers ATT&CK heuristique (7 techniques) ; correspondance CPE sans logique AND ni pré-versions.
- Jeu A2 pilote réutilisé pour le réglage ; la mesure finale porte sur un jeu neuf mais de 30 questions seulement.
- Dépendance au modèle local choisi ; les résultats d'A2 ne se transposent pas à un autre modèle.

## 10. Conclusion et perspectives

Le système produit un bulletin de priorités sourcé à partir de données publiques et d'un parc fictif de 60 actifs. Sur les 1 027 CVE évaluées, dont 19 présentes dans KEV, F6 obtient une AUC de 0,9756 et une précision@20 de 45 %, contre respectivement 0,9309 et 22 % pour CVSS seul. F6 satisfait ainsi le critère de comparaison défini avec la baseline CVSS, mais reste inférieur à EPSS seul, qui obtient une AUC de 0,9949 et une précision@20 de 75 %. L'évaluation A2 atteint 100 % d'exactitude sur 30 questions neuves, tandis que la revue humaine A3 confirme 22 sources sur 30 (73,3 %). Ces résultats restent limités par la taille des échantillons, le caractère fictif du parc et les limites de la vérité terrain KEV. Perspectives : mapping CVE vers ATT&CK par un classifieur NLP évalué sur un échantillon annoté ; prise en compte de la logique AND des CPE ; un parc plus grand et un second jeu de vérité terrain plus proche du risque local ; poids appris plutôt que fixés, avec validation séparée.

## Annexes
- A. Questions Cypher (`eval/questions.json`, `eval/questions_test.json`).
- B. Exemple de bulletin (`output/bulletin.md`).
- C. Journal des exécutions (`eval/runs_log.csv`).
- D. Modèle du graphe et inventaire (`data/inventory/inventory.csv`).
