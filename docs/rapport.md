# Prioriser les CVE d'un parc de 50 actifs : graphe Neo4j et agents NVD, EPSS et ATT&CK, comparés au tri par CVSS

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

## 4. Inventaire fictif et correspondance logiciel/CPE

L'inventaire est généré par `src/inventory.py` avec une graine fixe : 60 actifs, 202 lignes actif-logiciel, 14 produits courants (serveurs web, bases de données, CI, supervision, CMS), choisis pour leur correspondance CPE simple, comme le recommandait le cahier des charges. Chaque actif a un rôle, un environnement, une exposition et une criticité de 1 à 5. Aucune donnée réelle.

La correspondance relie une version précise de logiciel aux plages de versions de NVD (`versionStartIncluding`, `versionEndExcluding`, etc.). Un comparateur de versions tolérant gère les suffixes en lettres (par exemple `1.1.1k`). Résultat : 4 571 CVE collectées, dont 1 027 touchent réellement une version présente dans le parc.

Limites : seules les entrées `vulnerable: true` sont lues ; la logique AND (système plus application) est ignorée ; les pré-versions (beta, rc) ne sont pas gérées.

Lien CVE vers ATT&CK : ATT&CK ne publie pas de correspondance officielle. Nous utilisons une heuristique à base de mots-clés de la description et de CWE (par exemple « remote code execution » vers T1190). Elle produit 680 liens vers 7 techniques seulement. C'est une association heuristique, jamais comptée comme source confirmée.

## 5. Les agents

**Agent de collecte** (`src/ingest_cve.py`) : va chercher une CVE par identifiant dans NVD, vérifie si elle touche un logiciel du parc (même comparateur de versions), récupère son EPSS, l'associe à ATT&CK et la charge dans le graphe. Il refuse une CVE introuvable ou sans effet sur le parc.

**Agent de corrélation** (`src/correlation.py`) : traduit une question en français en requête Cypher. Le prompt contient le schéma, les valeurs possibles, des règles précises (directions des relations, `DISTINCT`, colonnes demandées) et deux exemples. Garde-fous : filtre de mots interdits (CREATE, MERGE, DELETE, SET, CALL…) puis transaction en lecture seule ; en cas d'erreur, le message est renvoyé au modèle pour correction, trois essais au maximum.

**Agent de rédaction** (`src/writer.py`) : produit le bulletin. Chaque entrée contient une justification chiffrée déterministe (score, CVSS, EPSS, nombre d'actifs, actif le plus critique), des liens vers NVD, EPSS et, le cas échéant, ATT&CK, et une analyse de deux phrases rédigée par le LLM à partir des seuls faits. L'analyse est signalée « à relire » et ses nombres sont contrôlés par A3.

**Orchestration** (`src/agents_graph.py`, LangGraph) : collecte, corrélation, rédaction, vérification.

## 6. Score de priorité F6

score(CVE, actif) = 100 x (0,30 x CVSS/10 + 0,45 x EPSS_log + 0,25 x criticité/5) x facteur d'exposition

avec EPSS_log = min(1, log10(1 + 99 x EPSS) / 2) (EPSS est très asymétrique : l'échelle logarithmique évite d'écraser ce terme) et un facteur d'exposition de 1,0 pour un actif exposé à Internet, 0,85 sinon. Le score d'une CVE est le maximum sur ses actifs concernés.

Les poids sont des choix documentés, pas des paramètres ajustés sur KEV. Une analyse de sensibilité (`src/eval_sensitivity.py`) rapporte l'effet de variantes : [À REMPLIR : tableau de sensibilité de `docs/resultats.md`].

## 7. Évaluation

### 7.1 Protocole
Fixé avant le développement (`eval/protocole.md`) : vérité terrain KEV, baseline CVSS seul, métriques (précision@10/20/50, rang moyen et médian des CVE KEV, AUC), égalités départagées au hasard avec graine fixée et moyennées sur 200 tirages. Chaque exécution est consignée dans `eval/runs_log.csv` (date, commit, modèle, paramètres).

### 7.2 A1 : comparaison au tri CVSS
Jeu : 1 027 CVE du parc, 19 présentes dans KEV. [À REMPLIR : tableau A1 final de `docs/resultats.md`, commit et date.]

Premier run (6 décembre) : AUC 0,931 pour le CVSS, 0,976 pour F6, 0,995 pour EPSS seul ; précision@20 de 0,22, 0,45 et 0,75. F6 dépasse le CVSS (critère du protocole atteint) mais EPSS seul fait mieux. Explication : KEV mesure l'exploitation mondiale, donc la criticité de nos actifs ne peut pas l'améliorer, et EPSS est lui-même construit sur des données d'exploitation observées. Les poids n'ont pas été modifiés pour battre EPSS : ce serait circulaire.

### 7.3 A2 : requêtes Cypher
Historique des runs sur le jeu pilote (`eval/questions.json`) : de 46,7 % d'exactitude (modèle 3B) à 80 % (24/30, modèle 7B), après clarification de quelques énoncés. Ce jeu a servi à régler le prompt : ce n'est pas une mesure indépendante. Mesure finale sur 30 questions neuves (`eval/questions_test.json`), prompt gelé : [À REMPLIR : exactitude A2 finale]. Seuil fixé avant le run : [À REMPLIR : seuil et date de l'historique du protocole].

Analyse d'erreurs : [À REMPLIR : synthèse de `docs/analyse_erreurs_A2.md`, catégories et exemples]. Observations déjà établies : plusieurs échecs viennent d'énoncés ambigus (égalités non départagées, « score » ambigu) ; un échec est une vraie erreur du modèle (liste renvoyée au lieu d'un comptage).

### 7.4 A3 : sources du bulletin
Échantillon de 30 recommandations tirées avec la graine 42 parmi les 50 premières. Pré-contrôle automatique (liens bien formés, valeurs identiques au graphe, justification et nombres cohérents) : [À REMPLIR : résultat]. Ce contrôle ne prouve pas que les pages externes soutiennent les affirmations. Relecture humaine par les deux membres : [À REMPLIR : confirmées, incorrectes, non vérifiables, taux]. Une pré-revue par IA a aussi été faite : ses suggestions ne comptent pas comme résultat. Le taux pour les liens ATT&CK est rapporté à part, car l'association est heuristique.

### 7.5 A4 : nouvelle CVE
Une CVE fictive (`demo/new_cve.json`, supprimée après usage) ou une CVE réelle ingérée par identifiant apparaît dans le bulletin avec sa justification : [À REMPLIR : capture avant/après].

## 8. Sécurité, gouvernance et éthique

- **N2** : aucun secret dans le dépôt, `.env` ignoré, contrôle automatique des motifs de clés.
- **N3** : données publiques ou fictives uniquement.
- **N6** : aucune remédiation automatique ; le Cypher généré est filtré et exécuté en lecture seule ; l'analyse du LLM est signalée à relire.
- **Risques d'un système de priorisation automatique** : un classement trop confiant peut faire négliger une CVE hors du haut de liste ; un LLM peut produire une requête ou un texte faux. Parades : sources citées, contrôle des chiffres, validation humaine, limites affichées dans chaque bulletin.
- **Modèle** : le même modèle est utilisé pour toutes les mesures finales.

## 9. Limites

- KEV mesure l'exploitation mondiale, pas le risque de ce parc ; la criticité des actifs ne peut pas être validée par KEV.
- EPSS peut être corrélé à KEV (données d'exploitation observées) ; l'écart EPSS contre F6 doit être lu avec cette réserve.
- Parc fictif ; logiciels choisis pour leur correspondance CPE simple, donc des produits très étudiés.
- Seulement 19 CVE KEV : les petits écarts ne sont pas significatifs.
- Lien CVE vers ATT&CK heuristique (7 techniques) ; correspondance CPE sans logique AND ni pré-versions.
- Jeu A2 pilote réutilisé pour le réglage ; la mesure finale porte sur un jeu neuf mais de 30 questions seulement.
- Dépendance au modèle local choisi ; les résultats d'A2 ne se transposent pas à un autre modèle.

## 10. Conclusion et perspectives

Le système produit un bulletin de priorités sourcé à partir de données publiques et d'un parc fictif, et le score F6 améliore nettement le tri par CVSS sur la vérité terrain KEV, sans atteindre EPSS seul. [À REMPLIR : conclusion avec les chiffres finaux.] Perspectives : mapping CVE vers ATT&CK par un classifieur NLP évalué sur un échantillon annoté ; prise en compte de la logique AND des CPE ; un parc plus grand et un second jeu de vérité terrain plus proche du risque local ; poids appris plutôt que fixés, avec validation séparée.

## Annexes
- A. Questions Cypher (`eval/questions.json`, `eval/questions_test.json`).
- B. Exemple de bulletin (`output/bulletin.md`).
- C. Journal des exécutions (`eval/runs_log.csv`).
- D. Modèle du graphe et inventaire (`data/inventory/inventory.csv`).
