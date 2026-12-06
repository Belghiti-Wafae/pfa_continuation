# CDC 16 : Prioriser les CVE d'un parc de 50 actifs

Graphe Neo4j et agents (NVD, EPSS, ATT&CK), comparés au tri par CVSS.

EMSI · Filière IA & Data · Projets encadrés S9 · 2026/2027 · Encadrante : Pr. Lalla Amina Charaf
Équipe : [noms des membres]

## Objectif

Le tri par score CVSS mesure la gravité théorique d'une vulnérabilité, pas le risque réel pour un parc donné. Ce projet :

1. collecte les CVE publiques (NVD), la probabilité d'exploitation (EPSS) et les techniques d'attaque (MITRE ATT&CK) ;
2. les relie à un parc **fictif** de 60 actifs dans un graphe Neo4j ;
3. produit un bulletin de priorités où chaque recommandation cite ses sources ;
4. mesure si ce classement place les CVE réellement exploitées (CISA KEV) plus haut que le tri par CVSS seul.

Aucune donnée réelle, aucun scan, aucune action automatique : les données sont publiques ou fictives (N3) et toute remédiation reste soumise à validation humaine (N6).

## Architecture

```
NVD, EPSS, ATT&CK  ->  copie locale (data/raw)  ->  correspondance CPE + mapping ATT&CK (data/processed)
                                                            |
Inventaire fictif (CSV)  ----------------------------->  Graphe Neo4j
                                                            |
                          Agent de corrélation (question -> Cypher, lecture seule)
                          Score de priorité F6  ->  Agent de rédaction  ->  Bulletin (output/)

CISA KEV  ->  évaluation uniquement (vérité terrain). Jamais dans le graphe ni dans le score.
```

Modèle du graphe :

```
(:Asset)-[:RUNS]->(:Software)<-[:AFFECTS]-(:CVE)-[:MAPPED_TO]->(:Technique)
(:Asset)-[:AT_RISK {score}]->(:CVE)
```

| Nœud | Propriétés principales |
|---|---|
| Asset | id, hostname, role, environment (`prod`/`staging`/`dev`), exposure (`internet`/`internal`), criticality (1 à 5) |
| Software | key (`vendor:product:version`), vendor, product, version, cpe |
| CVE | id, cvss, severity, epss, epss_percentile, published, description, cwe, url |
| Technique | id, name, tactic, url |

## Prérequis

- Python 3.11 ou plus récent
- Docker et Docker Compose
- Un LLM, au choix :
  - **API gratuite compatible OpenAI** (par exemple Groq : clé sur console.groq.com, sans carte bancaire, avec limites de débit), ou
  - **Ollama en local** (gratuit, plus lent sans GPU).
- Optionnel : une clé NVD gratuite (nvd.nist.gov/developers/request-an-api-key) pour accélérer la collecte.

## Installation

```bash
git clone <url-du-depot> && cd <dossier>
python3 -m venv .venv && source .venv/bin/activate     # Windows : .venv\Scripts\activate
pip install -r requirements.txt
```

`requirements.txt` (versions figées, exigence N1) :

```
neo4j==5.26.0
requests==2.32.3
python-dotenv==1.0.1
pytest==8.3.4
```

Créez un fichier `.env` à la racine. **Il est exclu de Git (N2), ne le commitez jamais.**

```
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=choisissez-un-mot-de-passe        # 8 caractères minimum
NVD_API_KEY=                                     # optionnel
SEED=42

# LLM : option A, API gratuite compatible OpenAI (exemple Groq)
LLM_PROVIDER=groq
LLM_API_KEY=gsk_votre_cle
LLM_BASE_URL=https://api.groq.com/openai/v1
LLM_MODEL=llama-3.3-70b-versatile                # vérifier la liste des modèles de votre compte

# LLM : option B, Ollama local
# LLM_PROVIDER=ollama
# OLLAMA_URL=http://localhost:11434
# LLM_MODEL=qwen2.5:7b
```

Votre `.gitignore` doit contenir au minimum :

```
.env
.venv/
data/raw/
__pycache__/
```

Démarrez Neo4j :

```bash
docker compose up -d neo4j
```

Navigateur Neo4j : http://localhost:7474 (utilisateur `neo4j`, mot de passe du `.env`).

## Exécution pas à pas

Chaque commande se lance depuis la racine, venv activé.

| Étape | Commande | Résultat | Exigence |
|---|---|---|---|
| 1. Inventaire fictif | `python -m src.inventory` | `data/inventory/inventory.csv` (60 actifs, graine 42) | F2, N1 |
| 2. Collecte | `python -m src.collect` | copie locale dans `data/raw/` (NVD, KEV, ATT&CK) | F1 |
| 3. Préparation | `python -m src.build` | correspondance CPE, EPSS, mapping ATT&CK dans `data/processed/` | F1 |
| 4. Graphe | `python -m src.graph` | graphe Neo4j chargé (efface la base au démarrage) | F3 |
| 5. Bulletin | `python -m src.writer` | `output/bulletin.md` | F5, F6 |
| 6. Évaluation A1 | `python -m src.eval_a1` | comparaison CVSS, EPSS, score F6 | A1 |
| 7. Évaluation A2 | `python -m src.eval_a2` | exactitude des requêtes Cypher sur 30 questions | A2 |
| 8. Démo | `python -m src.demo_new_cve` | ajout d'une CVE fictive et bulletin avant/après | A4 |

La collecte NVD est longue la première fois (limites de débit). Elle est mise en cache : relancer ne retélécharge rien. Pour forcer un nouveau téléchargement, supprimez les fichiers concernés de `data/raw/`.

Interroger le graphe en langage naturel (F4) :

```python
from src.correlation import answer
print(answer("Quels actifs exécutent nginx ?"))
```

Tester que le LLM répond :

```bash
python -c "from src import llm; print(llm.chat([{'role':'user','content':'Réponds seulement OK'}]))"
```

Vérifier le graphe dans le navigateur Neo4j :

```cypher
MATCH (a:Asset)-[:RUNS]->(s:Software)<-[:AFFECTS]-(c:CVE)
RETURN a, s, c LIMIT 25
```

## Score de priorité (F6)

```
score(CVE, actif) = 100 x (0,30 x CVSS/10 + 0,45 x EPSS_log + 0,25 x criticité/5) x facteur_exposition
EPSS_log = min(1, log10(1 + 99 x EPSS) / 2)
facteur_exposition = 1,0 (internet) ou 0,85 (internal)
score(CVE) = maximum sur les actifs concernés
```

Les poids sont une proposition à justifier dans le rapport, avec une analyse de sensibilité. **KEV n'intervient jamais dans le score.**

## Protocole d'évaluation

- **Vérité terrain (A1)** : CVE présentes dans KEV, retiré de tous les signaux de priorisation.
- **Baseline** : tri par CVSS seul. EPSS seul sert de comparaison intermédiaire.
- **Métriques** : précision@10/20/50, rang moyen et médian des CVE KEV, AUC.
- **Égalités** : le CVSS crée de très nombreux ex aequo, donc départage aléatoire avec graine fixée (42), moyenné sur 200 tirages.
- **A2** : 30 questions avec requête Cypher de référence (`eval/questions.json`), exactitude d'exécution.
- **A3** : vérification des sources sur 30 recommandations (contrôles automatiques, puis relecture humaine).
- **A4** : une CVE fictive ajoutée apparaît dans le bulletin avec sa justification.
- **Traçabilité (N5)** : chaque évaluation écrit un fichier dans `runs/` (date, commit Git, modèle, paramètres).

Détails : `docs/protocole_evaluation.md`.

## Limites connues

- **KEV mesure l'exploitation mondiale**, pas le risque de ce parc. La criticité des actifs ne peut pas être validée par KEV.
- **EPSS peut être corrélé à KEV** (il repose sur des données d'exploitation observées).
- **Le parc est fictif** et ses logiciels sont choisis pour leur correspondance CPE simple.
- **Mapping CVE vers ATT&CK** : heuristique par mots-clés et CWE, ATT&CK ne fournissant pas de mapping officiel.
- **Correspondance CPE** : seules les entrées `vulnerable: true` sont lues, la logique AND (système plus application) est ignorée, les pré-versions (beta, rc) ne sont pas gérées.
- **Modèle hébergé** : un modèle d'API gratuite peut changer ou être retiré, et la graine ne garantit pas un résultat identique. Utilisez le même modèle pour toutes les mesures et notez-le dans le rapport.
- **Peu de CVE KEV possibles** dans le parc : relevez l'effectif après la collecte et ne sur-interprétez pas de petits écarts.

## Sécurité

- Aucun secret dans le dépôt : clés et mots de passe uniquement dans `.env` (N2).
- Cypher généré par le LLM : filtre de mots interdits (`CREATE`, `MERGE`, `DELETE`, `SET`, `CALL`…) **et** transaction en lecture seule (N6).
- Données externes (NVD, EPSS, KEV, ATT&CK) traitées comme non fiables : téléchargées une fois, jamais exécutées.
- Les chiffres et les sources du bulletin viennent du graphe, jamais du LLM, qui ne rédige que la justification.

### Évaluation A3 des sources

Depuis la racine du dépôt, lancez `python -m src.eval_a3`. Le script examine un échantillon reproductible de 30 recommandations parmi les 50 premières, vérifie les citations et les faits rendus par rapport au graphe, puis crée une feuille `eval/a3_review_<timestamp>.csv`. Il ne contacte pas les sites externes et son pré-contrôle ne constitue pas une confirmation de leur contenu.

Un relecteur doit ouvrir les sources officielles et compléter `review_status` (`confirmed`, `incorrect` ou `unverifiable`) et `reviewer`; ajouter une note pour les deux derniers statuts. Finalisez ensuite avec `python -m src.eval_a3 --finalize-review eval/a3_review_<timestamp>.csv`. Le taux A3 final est calculé uniquement à partir des entrées confirmées par un humain. Le nom exact de la feuille est affiché par la première commande.

## Structure du dépôt

```
.
├── README.md
├── .env                  # local, hors Git
├── docker-compose.yml    # Neo4j (version figée)
├── requirements.txt
├── data/
│   ├── inventory/        # inventory.csv (fictif)
│   ├── raw/              # copies locales NVD, EPSS, KEV, ATT&CK (hors Git)
│   └── processed/        # CVE, techniques, liens
├── src/
│   ├── inventory.py      # F2
│   ├── collect.py        # F1
│   ├── match.py          # correspondance logiciel/version et CPE
│   ├── build.py          # EPSS, mapping ATT&CK, jeu traité
│   ├── graph.py          # F3
│   ├── scoring.py        # F6
│   ├── llm.py            # client LLM (API gratuite ou Ollama)
│   ├── correlation.py    # F4
│   ├── writer.py         # F5
│   ├── eval_a1.py        # A1
│   ├── eval_a2.py        # A2
│   ├── demo_new_cve.py   # A4
│   └── runlog.py         # N5
├── eval/questions.json   # 30 questions Cypher
├── output/               # bulletins, résultats
├── runs/                 # journal des exécutions
└── docs/                 # note de cadrage, protocole, rapport
```

## Planning

| Période | Étape |
|---|---|
| 22-28 nov 2026 | Cadrage, inventaire, collecte (jalon 1) |
| 30 nov-5 déc | Squelette de bout en bout (séance 3) |
| 7-12 déc | MVP démontré en direct (séance 4, jalon 2) |
| 14-19 déc | Baseline et premiers résultats (séance 5) |
| 21-26 déc | Gel fonctionnel et résultats (séance 6, jalon 3) |
| 28 déc-2 jan | Répétition et finalisation (séance 7) |
| 3 jan 2027 | Dépôt : rapport, code, supports, vidéo de secours |
| 4-7 jan 2027 | Soutenance |

## Équipe

| Membre | Rôle |
|---|---|
| wafae belghiti | Chef de projet |
| khadija malki | Responsable évaluation |
| wafae belghiti  | Responsable infrastructure |
| khadija malki  | Responsable rapport |

## Dépannage

| Symptôme | Piste |
|---|---|
| `KeyError: 'NEO4J_PASSWORD'` | Le `.env` est absent ou ne contient pas `NEO4J_PASSWORD`. |
| Connexion Neo4j refusée | `docker compose ps` : le conteneur est-il démarré ? Attendez une vingtaine de secondes après le démarrage. |
| Collecte NVD très lente ou erreur 403 | Limite de débit : ajoutez `NVD_API_KEY` ou relancez plus tard (le cache reprend où vous en étiez). |
| Erreur 401 du LLM | Clé `LLM_API_KEY` invalide. |
| Erreur 400 ou 404 du LLM | Nom de modèle inexistant : listez ceux de votre compte. |
| Erreur 429 du LLM | Limite de débit : le client réessaie, sinon attendez la réinitialisation du quota. |
| Moins de CVE que prévu | Vérifiez les fichiers `data/raw/nvd_*.json` et le format de sortie de l'API NVD. |

## Références

- NVD : nvd.nist.gov
- EPSS : first.org/epss
- CISA KEV : cisa.gov/known-exploited-vulnerabilities-catalog
- MITRE ATT&CK : attack.mitre.org
- Neo4j : neo4j.com/docs