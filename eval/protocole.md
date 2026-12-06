# Protocole d'évaluation


| Élément | Choix |
|---|---|
| Question posée | Le score de priorité (CVSS, EPSS, criticité de l’actif) place-t-il plus haut les CVE réellement exploitées (KEV) que le tri par CVSS seul, sur notre parc fictif de 60 actifs ? |
| Métrique(s) | A1 : précision@10, @20 et @50, rang moyen et médian des CVE KEV, AUC. A2 : exactitude d’exécution des requêtes Cypher. A3 : taux de sources confirmées.|
| Jeu de test | A1 : toutes les CVE qui touchent au moins un actif de l’inventaire (versions exactes) ; positives = celles présentes dans KEV, KEV retiré de tous les signaux de priorisation (graphe, score, prompts). A2 : 30 questions avec requête Cypher de référence (eval/questions.json), exemples du prompt distincts de ces questions. A3 : 30 recommandations tirées au hasard (graine 42) parmi les 50 premières du bulletin. |
| Baseline | Tri par CVSS seul. EPSS seul sert de comparaison intermédiaire. |
| Conditions | Copie locale NVD et KEV datée, date EPSS notée. Neo4j 5.26 Community. Modèle Ollama et version consignés à chaque exécution, température 0, graine 42. Égalités : le CVSS crée de très nombreux ex aequo, donc départage aléatoire avec graine fixée (42), moyenné sur 200 tirages. Chaque exécution enregistrée dans runs/ (date, commit, modèle, paramètres). |
| Critère de succès | A1 : le score F6 est meilleur que le CVSS seul s’il obtient une AUC et une précision@20 supérieures sur la moyenne des 200 tirages ; on reporte l’écart, et on n’interprète pas un écart de quelques CVE KEV. A2 et A3 : seuils chiffrés à fixer en équipe avant le premier run.|

## Historique des modifications

| Date | Modification | Raison |
|---|---|---|
|2026-11-29|Version initiale du protocole|Jalon 1 : fixer le protocole avant de développer|