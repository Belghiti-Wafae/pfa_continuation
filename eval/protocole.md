# Protocole d'évaluation


| Élément | Choix |
|---|---|
| Question posée | Le score de priorité (CVSS, EPSS, criticité de l’actif) place-t-il plus haut les CVE réellement exploitées (KEV) que le tri par CVSS seul, sur notre parc fictif de 60 actifs ? |
| Métrique(s) | A1 : précision@10, @20 et @50, rang moyen et médian des CVE KEV, AUC. A2 : exactitude d’exécution des requêtes Cypher. A3 : taux de sources confirmées.|
| Jeu de test | A1 : toutes les CVE qui touchent au moins un actif de l’inventaire (versions exactes) ; positives = celles présentes dans KEV, KEV retiré de tous les signaux de priorisation (graphe, score, prompts). A2 : 30 questions avec requête Cypher de référence (eval/questions.json), exemples du prompt distincts de ces questions. A3 : 30 recommandations tirées au hasard (graine 42) parmi les 50 premières du bulletin produit à partir du graphe. |
| Baseline | Tri par CVSS seul. EPSS seul sert de comparaison intermédiaire. |
| Conditions | Copie locale NVD et KEV datée, date EPSS notée. Neo4j 5.26 Community. Modèle Ollama et version consignés à chaque exécution, température 0, graine 42. Égalités : le CVSS crée de très nombreux ex aequo, donc départage aléatoire avec graine fixée (42), moyenné sur 200 tirages. Un CVSS manquant est classé après les scores CVSS disponibles (il n'est pas assimilé à 0). Précision@k divise par min(k, nombre de CVE classées). A2 ignore l'ordre des lignes et les alias, mais préserve l'ordre des colonnes et les doublons; les valeurs flottantes sont arrondies à 4 décimales. Chaque exécution enregistrée dans runs/ (date, commit, modèle, paramètres). |
| Critère de succès | A1 : le score F6 est meilleur que le CVSS seul s’il obtient une AUC et une précision@20 supérieures sur la moyenne des 200 tirages ; on reporte les écarts, leur variabilité et le nombre de CVE KEV, sans surinterpréter un écart de quelques CVE. A2 et A3 : seuils chiffrés à fixer en équipe avant la mesure de référence; les runs A2 déjà réalisés sont des pilotes itératifs. Pour A3, le taux final porte sur les recommandations confirmées par un relecteur humain; le pré-contrôle automatique est rapporté séparément et ne prouve pas l’exactitude du contenu des sources.|

## Historique des modifications

| Date | Modification | Raison |
|---|---|---|
|2026-11-29|Version initiale du protocole|Jalon 1 : fixer le protocole avant de développer|
|2026-12-06|Précision des règles A1 pour les CVSS manquants et les petits jeux|Éviter de confondre un CVSS absent avec un score nul et définir le dénominateur de précision@k|
|2026-12-06|Premier run A2 exploratoire : exécution 96,7 %, exactitude 46,7 %|Le prompt est renforcé après le diagnostic; un rerun sur le même jeu est itératif et ne constitue pas une mesure indépendante|
|2026-12-06|Correction de la référence Q19 et précision Cypher sur le comptage distinct de tuples|Aligner la référence avec les combinaisons produit-version demandées et éviter les appels invalides à `count(DISTINCT x, y)`|
|2026-12-06|Clarification des questions Q02, Q06 et Q29 : noms d’hôtes uniquement|Aligner explicitement le format demandé sur les colonnes des requêtes de référence|
|2026-12-06|Clarification des questions Q12 et Q18 : identifiant CVE et toutes ses métadonnées|Aligner les énoncés et références sur le format détaillé choisi pour les CVE|
|2026-12-06|Implémentation A3 : échantillonnage reproductible, pré-contrôles et feuille de revue humaine|Séparer la cohérence automatique des citations/faits avec le graphe de la confirmation humaine du contenu des sources|
|2026-12-13|Jeu A2 final prévu : eval/questions_test.json (30 questions neuves, jamais soumises à l'agent)|eval/questions.json a servi à régler le prompt : la mesure finale doit porter sur un jeu indépendant|
|2026-12-13|A3 : contrôle des nombres de l'analyse rédigée par LLM (séparée de la justification factuelle)|Éviter qu'un texte généré introduise des valeurs absentes des faits ; l'analyse n'est pas une source|
|2026-12-13|A4 : démonstration par CVE fictive (supprimée après usage) et par ingestion d'un identifiant NVD|Démontrer l'ajout d'une CVE sans polluer les mesures|
|2026-12-13|A1 : analyse de sensibilité des poids de F6 (eval_sensitivity)|Rapporter l'effet des poids sans les ajuster sur KEV|

## Procédure A3

1. `python -m src.eval_a3` récupère les 50 premières recommandations par le même calcul et rendu que le bulletin, sans remplacer `output/bulletin.md`, puis en tire 30 avec la graine 42.
2. Le pré-contrôle compare les CVE, rangs, scores, CVSS, EPSS, actifs et justifications affichés aux faits du graphe; il vérifie aussi la correspondance exacte des liens NVD, EPSS et ATT&CK attendus. Il journalise `taux_sources_auto_conformes` et crée une feuille `eval/a3_review_<timestamp>.csv`.
3. Un relecteur ouvre les liens officiels de chaque recommandation échantillonnée et inscrit `confirmed`, `incorrect` ou `unverifiable` dans `review_status`, son nom dans `reviewer`, et une note pour tout statut autre que `confirmed`. Le pré-contrôle ne vérifie pas la disponibilité en direct des sites ni la vérité de leur contenu.
4. `python -m src.eval_a3 --finalize-review eval/a3_review_<timestamp>.csv` vérifie que les 30 entrées ont été examinées et journalise `taux_sources_confirmees = nombre confirmed / 30`, ainsi que les nombres incorrect et unverifiable.