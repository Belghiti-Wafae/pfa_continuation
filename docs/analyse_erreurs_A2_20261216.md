# Analyse d'erreurs A2 (20261216T220448371549Z_A2.json)

2 échecs analysés.

| Id | Catégorie | Détail |
|---|---|---|
| T10 | valeurs_differentes | même forme, valeurs différentes (égalités non départagées, mauvaise propriété ?) |
| T24 | valeurs_differentes | même forme, valeurs différentes (égalités non départagées, mauvaise propriété ?) |

### T10 : Combien de CVE distinctes affectent wordpress ?

Générée :
```cypher
MATCH (c:CVE)<-[:AFFECTS]-(s:Software {product: 'wordpress'})
RETURN count(DISTINCT c)
```
Référence :
```cypher
MATCH (c:CVE)-[:AFFECTS]->(:Software {product:'wordpress'}) RETURN count(DISTINCT c)
```

### T24 : Quelle est la moyenne des scores EPSS des CVE qui affectent nginx ?

Générée :
```cypher
MATCH (s:Software {product: 'nginx'})<-[:AFFECTS]-(c:CVE)
RETURN avg(DISTINCT c.epss) AS average_epss
```
Référence :
```cypher
MATCH (c:CVE)-[:AFFECTS]->(:Software {product:'nginx'}) RETURN avg(c.epss)
```