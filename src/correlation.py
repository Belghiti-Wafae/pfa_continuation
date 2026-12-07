import re
from src import llm
from src.graph import read

SCHEMA = """Schéma Neo4j :
(:Asset {id, hostname, role, environment ('prod'|'staging'|'dev'), exposure ('internet'|'internal'), criticality (1..5)})
(:Software {key, vendor, product, version, cpe})
(:CVE {id, cvss, severity ('LOW'|'MEDIUM'|'HIGH'|'CRITICAL'), epss (0..1), epss_percentile, published ('YYYY-MM-DD'), description, cwe, url})
(:Technique {id, name, tactic})
Relations directionnelles :
(:Asset)-[:RUNS]->(:Software)
(:CVE)-[:AFFECTS]->(:Software)
(:CVE)-[:MAPPED_TO]->(:Technique)
Pour relier les CVE affectant un actif : (:Asset)-[:RUNS]->(:Software)<-[:AFFECTS]-(:CVE).
Valeurs de Software.product : nginx, http_server, openssl, openssh, php, tomcat, log4j, postgresql, mysql, redis, jenkins, grafana, wordpress, confluence_server.
Identifiants d'actifs : 'A001'..'A060'."""
FEWSHOT = """Exemples :
Q: Combien d'actifs de staging ?
Cypher: MATCH (a:Asset {environment:'staging'}) RETURN count(a)
Q: Quels logiciels tournent sur l'actif A007 ?
Cypher: MATCH (:Asset {id:'A007'})-[:RUNS]->(s:Software) RETURN s.product, s.version"""
SYSTEM = (f"Tu traduis des questions en français en requêtes Cypher Neo4j 5.\n{SCHEMA}\n"
          "Règles impératives : LECTURE SEULE ; n'utilise que les labels, propriétés et relations ci-dessus, "
          "en respectant exactement leur direction. Il n'existe pas de relation directe Asset-AFFECTS-CVE ni "
          "Technique-MAPPED_TO-CVE. Pour un identifiant ATT&CK comme T1190, filtre Technique.id, pas Technique.name. "
          "Retourne uniquement les colonnes demandées, dans l'ordre demandé; n'ajoute pas d'identifiant ou de "
          "propriété non sollicités. Utilise DISTINCT quand la question demande des valeurs uniques ou qu'un parcours "
          "peut dupliquer les entités. Pour compter les versions logicielles, compte les nœuds Software; ne combine "
          "pas leurs chaînes avec un opérateur arithmétique. Pour compter des combinaisons distinctes de propriétés, "
          "utilise WITH DISTINCT n.prop1 AS p1, n.prop2 AS p2 puis RETURN count(*). En Cypher, "
          "count(DISTINCT p1, p2) est invalide : count accepte une seule expression. Pour classer des actifs, "
          "regroupe les résultats par Asset; pour classer des CVE, regroupe-les par CVE. Pour un classement limité, "
          "trie selon le critère "
          "demandé puis par identifiant pour départager. Réponds UNIQUEMENT par la requête dans un bloc "
          "```cypher```.\n"
          f"{FEWSHOT}")
FORBID = re.compile(r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|CALL|LOAD|FOREACH)\b", re.I)

def read_only(c): return not FORBID.search(re.sub(r"'[^']*'|\"[^\"]*\"", "''", c))
def extract(t):
    m = re.search(r"```(?:cypher)?\s*(.*?)```", t, re.S | re.I)
    return (m.group(1) if m else t).strip().rstrip(";")

def answer(question, tries=3):
    cypher = err = None
    for n in range(1, tries + 1):
        msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": question}]
        if err: msgs += [{"role": "assistant", "content": f"```cypher\n{cypher}\n```"},
                         {"role": "user", "content": f"Cette requête a échoué : {err}\nCorrige-la en respectant "
                                                     "strictement les directions des relations, le schéma et les "
                                                     "colonnes demandées. Si l'erreur indique trop de paramètres "
                                                     "pour count, utilise WITH DISTINCT valeur1, valeur2 puis "
                                                     "RETURN count(*) au lieu de count(DISTINCT valeur1, valeur2)."}]
        cypher = extract(llm.chat(msgs))
        if not read_only(cypher): err = "requête non autorisée"; continue
        try: return dict(question=question, cypher=cypher, rows=read(cypher), attempts=n, error=None)
        except Exception as e: err = str(e)[:300]
    return dict(question=question, cypher=cypher, rows=[], attempts=tries, error=err)