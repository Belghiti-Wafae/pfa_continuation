# Analyse d'erreurs A2 (20261206T190242596600Z_A2.json)

6 échecs analysés.

| Id | Catégorie | Détail |
|---|---|---|
| Q13 | valeurs_differentes | même forme, valeurs différentes (égalités non départagées, mauvaise propriété ?) |
| Q22 | colonnes_en_trop | 3 colonnes générées contre 2 attendues (énoncé ambigu ?) |
| Q24 | valeurs_differentes | même forme, valeurs différentes (égalités non départagées, mauvaise propriété ?) |
| Q26 | colonnes_en_trop | 7 colonnes générées contre 2 attendues (énoncé ambigu ?) |
| Q27 | liste_au_lieu_d_un_comptage | la question demande un nombre, la requête renvoie des lignes |
| Q28 | resultat_vide | la requête ne renvoie aucune ligne alors que la référence en renvoie |

### Q13 : Quelles sont les dix CVE ayant le CVSS le plus élevé ?

Générée :
```cypher
MATCH (c:CVE)
RETURN c.id, c.cvss
ORDER BY c.cvss DESC
LIMIT 10
```
Référence :
```cypher
MATCH (c:CVE) WHERE c.cvss IS NOT NULL RETURN c.id AS cve, c.cvss AS cvss ORDER BY cvss DESC, cve ASC LIMIT 10
```

### Q22 : Quelles sont les dix CVE du parc avec la probabilité EPSS la plus élevée, avec leur score ?

Générée :
```cypher
MATCH (c:CVE)
RETURN c.id AS cve_id, c.epss AS epss_probability, c.cvss AS cvss_score
ORDER BY c.epss DESC
LIMIT 10
```
Référence :
```cypher
MATCH (c:CVE) WHERE c.epss IS NOT NULL RETURN c.id AS cve, c.epss AS epss ORDER BY epss DESC, cve ASC LIMIT 10
```

### Q24 : Quelles sont les dix CVE les plus récemment publiées, avec leur date ?

Générée :
```cypher
MATCH (c:CVE)
RETURN c.id, c.published
ORDER BY c.published DESC
LIMIT 10
```
Référence :
```cypher
MATCH (c:CVE) WHERE c.published IS NOT NULL RETURN c.id AS cve, c.published AS published ORDER BY published DESC, cve ASC LIMIT 10
```

### Q26 : Quels sont les cinq actifs affectés par le plus grand nombre de CVE distinctes ?

Générée :
```cypher
MATCH (a:Asset)-[:RUNS]->(s:Software)<-[:AFFECTS]-(c:CVE)
WITH a, count(DISTINCT c) AS cve_count
RETURN a.id, a.hostname, a.role, a.environment, a.exposure, a.criticality, cve_count
ORDER BY cve_count DESC
LIMIT 5
```
Référence :
```cypher
MATCH (a:Asset)-[:RUNS]->(:Software)<-[:AFFECTS]-(c:CVE) WITH a, count(DISTINCT c) AS total_cves RETURN a.hostname AS hostname, total_cves ORDER BY total_cves DESC, hostname ASC LIMIT 5
```

### Q27 : Combien de couples distincts actif-CVE sont concernés par au moins une vulnérabilité ?

Générée :
```cypher
MATCH (a:Asset)-[:RUNS]->(s:Software)<-[:AFFECTS]-(c:CVE)
RETURN DISTINCT a.id AS asset_id, c.id AS cve_id
```
Référence :
```cypher
MATCH (a:Asset)-[:RUNS]->(:Software)<-[:AFFECTS]-(c:CVE) WITH DISTINCT a, c RETURN count(*) AS total_asset_cve_pairs
```

### Q28 : Combien de CVE sont associées à chaque technique ATT&CK ?

Générée :
```cypher
MATCH (t:Technique)-[:MAPPED_TO]->(c:CVE)
RETURN t.id AS technique_id, count(DISTINCT c.id) AS cve_count
ORDER BY cve_count DESC, t.id
```
Référence :
```cypher
MATCH (t:Technique)<-[:MAPPED_TO]-(c:CVE) RETURN t.id AS technique, count(DISTINCT c) AS total_cves ORDER BY technique
```