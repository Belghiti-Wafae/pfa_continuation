# Bulletin de priorités - 2026-12-16

> Parc fictif. Aucune action automatique : toute remédiation passe par validation humaine (N6).

## 1. CVE-2024-4577 - 99.4/100
- CVSS 9.8 | EPSS 100.0 %
- Actifs : web-prod-033, web-prod-025, cms-prod-015, web-staging-057, web-dev-041
**Justification.** Score 99.4/100 : CVSS 9.8, EPSS 100.0 %, 6 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
**Analyse (rédigée par LLM, à relire).** La vulnérabilité CVE‑2024‑4577, notée 99,4 et classée CRITICAL avec un CVSS de 9,8, affecte six actifs, dont plusieurs sont exposés à Internet. Les actifs les plus critiques exposés à Internet (web‑prod‑033, web‑prod‑025, cms‑prod‑015) affichent des scores de risque élevés (99,4 ; 94,4 ; 89,4), ce qui indique un risque très élevé de compromission.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-4577) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2024-4577)

## 2. CVE-2026-109618 - 99.4/100
- CVSS 9.8 | EPSS 100.0 %
- Actifs : web-prod-033, web-prod-025, cms-prod-007, web-prod-009, cms-prod-015
- Techniques ATT&CK (association heuristique, non prouvée par la source) : T1190 Exploit Public-Facing Application
**Justification.** Score 99.4/100 : CVSS 9.8, EPSS 100.0 %, 15 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
**Analyse (rédigée par LLM, à relire).** La vulnérabilité CVE‑2026‑109618, notée 99,4 et classée CRITICAL avec un CVSS de 9,8, affecte 15 actifs, dont plusieurs serveurs web exposés à Internet et présentant des niveaux de criticité élevés (de 5 à 3). Avec un EPSS de 0,99999, la probabilité d’exploitation est quasi certaine, ce qui constitue un risque majeur pour le parc, notamment pour les hôtes web‑prod‑033, web‑prod‑025, cms‑prod‑007, web‑prod‑009 et cms‑prod‑015.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-109618) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2026-109618) · [ATT&CK T1190](https://attack.mitre.org/techniques/T1190)

## 3. CVE-2021-3711 - 98.23/100
- CVSS 9.8 | EPSS 88.6 %
- Actifs : web-prod-033, web-prod-025, web-prod-017, app-prod-034, ci-prod-021
- Techniques ATT&CK (association heuristique, non prouvée par la source) : T1499 Endpoint Denial of Service
**Justification.** Score 98.23/100 : CVSS 9.8, EPSS 88.6 %, 9 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
**Analyse (rédigée par LLM, à relire).** La vulnérabilité CVE‑2021‑3711, classée CRITICAL avec un score CVSS de 9,8 et un indice EPS S de 0,88583, touche neuf actifs dont plusieurs sont exposés à Internet (web‑prod‑033 avec un score de 98,23 et web‑prod‑025 avec un score de 93,23) et affichent des niveaux de criticité élevés (5). L’exploitation de cette faille, associée à la technique T1499 « Endpoint Denial of Service », pourrait provoquer une indisponibilité des services, impactant fortement les actifs à criticité 4 ou 5, qu’ils soient internes ou exposés.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-3711) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2021-3711) · [ATT&CK T1499](https://attack.mitre.org/techniques/T1499)

## 4. CVE-2023-38408 - 97.21/100
- CVSS 9.8 | EPSS 79.7 %
- Actifs : web-prod-033, web-prod-025, cms-prod-007, web-prod-009, cms-prod-015
- Techniques ATT&CK (association heuristique, non prouvée par la source) : T1190 Exploit Public-Facing Application
**Justification.** Score 97.21/100 : CVSS 9.8, EPSS 79.7 %, 60 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
**Analyse (rédigée par LLM, à relire).** La vulnérabilité CVE‑2023‑38408, notée 9,8 au CVSS et classée CRITICAL, touche plusieurs de nos actifs exposés à Internet, dont les serveurs web‑prod‑033 (criticalité 5) et web‑prod‑025 (criticalité 4). Avec un EPSS de 0,797, la probabilité d’exploitation est élevée, exposant fortement nos services publics à un risque d’exploitation via la technique d’exploitation d’applications accessibles publiquement (T1190).
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-38408) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2023-38408) · [ATT&CK T1190](https://attack.mitre.org/techniques/T1190)

## 5. CVE-2026-109619 - 94.3/100
- CVSS 8.1 | EPSS 100.0 %
- Actifs : web-prod-033, web-prod-025, cms-prod-007, web-prod-009, cms-prod-015
- Techniques ATT&CK (association heuristique, non prouvée par la source) : T1190 Exploit Public-Facing Application
**Justification.** Score 94.3/100 : CVSS 8.1, EPSS 100.0 %, 15 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
**Analyse (rédigée par LLM, à relire).** Cette vulnérabilité, classée « HIGH » avec un score de 94,3 et un CVSS de 8,1, présente un risque très élevé pour les cinq serveurs exposés à Internet, dont le plus critique (criticalité 5) ; leur exposition publique les rend particulièrement ciblables. De plus, l’indice EPS S de 0,99999 indique une probabilité quasi certaine d’exploitation, ce qui augmente la menace de compromission via la technique d’exploitation d’applications publiques (T1190).
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-109619) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2026-109619) · [ATT&CK T1190](https://attack.mitre.org/techniques/T1190)

## 6. CVE-2026-123158 - 93.24/100
- CVSS 8.1 | EPSS 89.6 %
- Actifs : web-prod-033, web-prod-025, cms-prod-007, web-prod-009, cms-prod-015
- Techniques ATT&CK (association heuristique, non prouvée par la source) : T1190 Exploit Public-Facing Application, T1078 Valid Accounts
**Justification.** Score 93.24/100 : CVSS 8.1, EPSS 89.6 %, 60 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
**Analyse (rédigée par LLM, à relire).** La vulnérabilité CVE‑2026‑123158, notée 93,24 avec un EPS de 0,89631, touche 60 actifs, dont plusieurs serveurs web et CMS exposés à Internet et présentant des niveaux de criticité allant de 3 à 5. Cette situation permet à un attaquant d’exploiter des applications accessibles publiquement (T1190) et d’utiliser des comptes valides (T1078), ce qui représente un risque élevé pour les actifs les plus critiques.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-123158) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2026-123158) · [ATT&CK T1190](https://attack.mitre.org/techniques/T1190) · [ATT&CK T1078](https://attack.mitre.org/techniques/T1078)

## 7. CVE-2023-44487 - 92.5/100
- CVSS 7.5 | EPSS 100.0 %
- Actifs : web-prod-033, web-prod-025, web-prod-009, web-prod-049, web-prod-017
- Techniques ATT&CK (association heuristique, non prouvée par la source) : T1499 Endpoint Denial of Service
**Justification.** Score 92.5/100 : CVSS 7.5, EPSS 100.0 %, 26 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
**Analyse (rédigée par LLM, à relire).** Cette vulnérabilité (CVE‑2023‑44487) possède un score de 92,5, une sévérité HIGH et un EPS S de 0,99999, ce qui indique un risque très élevé de compromission sur les 26 actifs du parc. Parmi les actifs exposés à Internet, plusieurs serveurs web (web‑prod‑033, web‑prod‑025, web‑prod‑009 et web‑prod‑049) affichent des scores supérieurs à 80 et des niveaux de criticité allant jusqu’à 5, ce qui augmente la probabilité d’une attaque de type Endpoint Denial of Service.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-44487) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2023-44487) · [ATT&CK T1499](https://attack.mitre.org/techniques/T1499)

## 8. CVE-2022-2068 - 91.54/100
- CVSS 7.3 | EPSS 96.4 %
- Actifs : web-prod-033, web-prod-025, web-prod-009, web-prod-049, web-prod-017
- Techniques ATT&CK (association heuristique, non prouvée par la source) : T1190 Exploit Public-Facing Application, T1059 Command and Scripting Interpreter
**Justification.** Score 91.54/100 : CVSS 7.3, EPSS 96.4 %, 20 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
**Analyse (rédigée par LLM, à relire).** La vulnérabilité CVE‑2022‑2068 possède un score de 91,54, une sévérité HIGH et un CVSS de 7,3, ce qui indique un risque important. Elle touche 20 actifs, dont quatre exposés à Internet avec des scores supérieurs à 80 et des niveaux de criticité élevés (5), et présente une probabilité d’exploitation très élevée (EPS = 0,96391).
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-2068) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2022-2068) · [ATT&CK T1190](https://attack.mitre.org/techniques/T1190) · [ATT&CK T1059](https://attack.mitre.org/techniques/T1059)

## 9. CVE-2022-1292 - 90.11/100
- CVSS 7.3 | EPSS 83.1 %
- Actifs : web-prod-033, web-prod-025, web-prod-009, web-prod-049, web-prod-017
- Techniques ATT&CK (association heuristique, non prouvée par la source) : T1190 Exploit Public-Facing Application, T1059 Command and Scripting Interpreter
**Justification.** Score 90.11/100 : CVSS 7.3, EPSS 83.1 %, 20 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
**Analyse (rédigée par LLM, à relire).** Cette vulnérabilité, classée « HIGH » avec un score de 90,11, touche 20 actifs dont quatre sont exposés à Internet, dont deux avec une criticité maximale de 5, ce qui augmente le risque d’exploitation publique. Avec un EPS de 0,83056, la probabilité d’exploitation est élevée, exposant le parc aux techniques d’exploitation d’applications publiques et d’interpréteur de commandes.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-1292) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2022-1292) · [ATT&CK T1190](https://attack.mitre.org/techniques/T1190) · [ATT&CK T1059](https://attack.mitre.org/techniques/T1059)

## 10. CVE-2022-0778 - 89.49/100
- CVSS 7.5 | EPSS 73.2 %
- Actifs : web-prod-033, web-prod-025, web-prod-017, app-prod-034, ci-prod-021
- Techniques ATT&CK (association heuristique, non prouvée par la source) : T1499 Endpoint Denial of Service
**Justification.** Score 89.49/100 : CVSS 7.5, EPSS 73.2 %, 9 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
**Analyse (rédigée par LLM, à relire).** La vulnérabilité CVE‑2022‑0778 possède un score de 89,49 et une sévérité HIGH, touchant 9 actifs dont plusieurs sont exposés directement à Internet. Avec un EPS de 0,73188 et des actifs critiques (criticité 4‑5), le risque de déni de service côté endpoint (Endpoint Denial of Service) est particulièrement élevé pour ces serveurs.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-0778) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2022-0778) · [ATT&CK T1499](https://attack.mitre.org/techniques/T1499)

## 11. CVE-2022-26134 - 89.4/100
- CVSS 9.8 | EPSS 100.0 %
- Actifs : wiki-prod-032, wiki-prod-016, wiki-prod-048, wiki-prod-008, wiki-staging-056
- Techniques ATT&CK (association heuristique, non prouvée par la source) : T1078 Valid Accounts, T1190 Exploit Public-Facing Application
**Justification.** Score 89.4/100 : CVSS 9.8, EPSS 100.0 %, 7 actif(s) concerné(s), dont wiki-prod-032 (criticité 3/5, internet).
**Analyse (rédigée par LLM, à relire).** La vulnérabilité CVE‑2022‑26134, classée CRITICAL avec un score CVSS de 9.8, touche plusieurs de nos serveurs Wiki exposés à Internet (wiki‑prod‑032, wiki‑prod‑016 et wiki‑prod‑048) qui affichent des scores de risque supérieurs à 84, ainsi que des actifs internes (wiki‑prod‑008, wiki‑staging‑056) avec des scores de 75,99 et 71,74. Avec un EPSS de 0,99999 et des niveaux de criticité allant jusqu’à 3, la probabilité d’exploitation est quasi certaine, constituant ainsi une menace majeure pour la disponibilité et la confidentialité de notre parc.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-26134) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2022-26134) · [ATT&CK T1078](https://attack.mitre.org/techniques/T1078) · [ATT&CK T1190](https://attack.mitre.org/techniques/T1190)

## 12. CVE-2023-22518 - 89.4/100
- CVSS 9.8 | EPSS 100.0 %
- Actifs : wiki-prod-032, wiki-prod-016, wiki-prod-048, wiki-prod-008, wiki-staging-056
- Techniques ATT&CK (association heuristique, non prouvée par la source) : T1190 Exploit Public-Facing Application, T1078 Valid Accounts
**Justification.** Score 89.4/100 : CVSS 9.8, EPSS 100.0 %, 7 actif(s) concerné(s), dont wiki-prod-032 (criticité 3/5, internet).
**Analyse (rédigée par LLM, à relire).** Cette vulnérabilité, classée CRITICAL avec un score CVSS de 9.8, touche plusieurs serveurs, dont deux exposés à Internet et ayant une criticité élevée, ce qui augmente fortement le risque d’exploitation via des applications publiques. Avec un EPS S de 0,99999, la probabilité d’exploitation est très élevée, et les techniques T1190 (Exploit Public‑Facing Application) et T1078 (Valid Accounts) montrent que des attaquants pourraient compromettre les comptes valides et exploiter les services accessibles.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-22518) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2023-22518) · [ATT&CK T1190](https://attack.mitre.org/techniques/T1190) · [ATT&CK T1078](https://attack.mitre.org/techniques/T1078)

## 13. CVE-2021-44790 - 89.06/100
- CVSS 9.8 | EPSS 96.5 %
- Actifs : cms-prod-007, cms-prod-031, cms-dev-023
**Justification.** Score 89.06/100 : CVSS 9.8, EPSS 96.5 %, 3 actif(s) concerné(s), dont cms-prod-007 (criticité 3/5, internet).
**Analyse (rédigée par LLM, à relire).** La vulnérabilité CVE‑2021‑44790, classée CRITICAL avec un score CVSS de 9,8, affecte trois actifs de votre parc : deux serveurs exposés à Internet (cms‑prod‑007, criticité 3 ; cms‑prod‑031, criticité 2) et un serveur interne (cms‑dev‑023, criticité 2). Avec un EPS S de 0,96527, la probabilité d’exploitation est très élevée, ce qui rend le risque global pour ces actifs particulièrement important.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-44790) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2021-44790)

## 14. CVE-2020-11984 - 88.43/100
- CVSS 9.8 | EPSS 90.4 %
- Actifs : cms-prod-007, cms-prod-031
**Justification.** Score 88.43/100 : CVSS 9.8, EPSS 90.4 %, 2 actif(s) concerné(s), dont cms-prod-007 (criticité 3/5, internet).
**Analyse (rédigée par LLM, à relire).** La vulnérabilité CVE‑2020‑11984, classée CRITICAL avec un score CVSS de 9.8, affecte deux serveurs exposés à Internet (cms‑prod‑007 et cms‑prod‑031) dont les scores de risque sont respectivement 88.43 et 83.43, ce qui représente un danger majeur pour le parc. Avec un EPS S de 0.90439, la probabilité d’exploitation est très élevée, rendant impératif de traiter rapidement ces deux actifs, notamment le plus critique (criticalité 3).
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-11984) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2020-11984)

## 15. CVE-2023-25690 - 87.71/100
- CVSS 9.8 | EPSS 84.0 %
- Actifs : cms-prod-007, cms-prod-047, cms-prod-031, cms-staging-055, cms-dev-023
**Justification.** Score 87.71/100 : CVSS 9.8, EPSS 84.0 %, 5 actif(s) concerné(s), dont cms-prod-007 (criticité 3/5, internet).
**Analyse (rédigée par LLM, à relire).** La vulnérabilité CVE‑2023‑25690, notée 9,8 sur l’échelle CVSS et classée CRITICAL, touche cinq serveurs du parc, dont trois exposés directement à Internet et affichant une criticité élevée. Avec un EPS S de 0,83968 et des scores de risque individuels compris entre 70,3 et 87,71, la probabilité d’exploitation est très élevée, constituant ainsi une menace majeure pour les services de production et de staging.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-25690) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2023-25690)

## 16. CVE-2023-0286 - 87.55/100
- CVSS 7.4 | EPSS 61.8 %
- Actifs : web-prod-033, web-prod-025, web-prod-009, web-prod-049, web-prod-017
- Techniques ATT&CK (association heuristique, non prouvée par la source) : T1499 Endpoint Denial of Service
**Justification.** Score 87.55/100 : CVSS 7.4, EPSS 61.8 %, 23 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
**Analyse (rédigée par LLM, à relire).** Cette vulnérabilité, classée « HAUTE » avec un score CVSS de 7,4, affecte 23 actifs dont la plupart sont exposés à Internet, dont plusieurs présentent une criticité maximale (5) et des scores supérieurs à 80, ce qui augmente fortement la probabilité d’une compromission. Elle est associée à la technique T1499 d’« Endpoint Denial of Service », ce qui signifie que les services critiques pourraient être rendus indisponibles, entraînant un impact opérationnel majeur pour le parc.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-0286) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2023-0286) · [ATT&CK T1499](https://attack.mitre.org/techniques/T1499)

## 17. CVE-2024-1874 - 87.51/100
- CVSS 9.4 | EPSS 32.8 %
- Actifs : web-prod-033, web-prod-025, cms-prod-015, web-staging-057, web-dev-041
- Techniques ATT&CK (association heuristique, non prouvée par la source) : T1190 Exploit Public-Facing Application, T1059 Command and Scripting Interpreter
**Justification.** Score 87.51/100 : CVSS 9.4, EPSS 32.8 %, 6 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
**Analyse (rédigée par LLM, à relire).** Cette vulnérabilité, classée CRITICAL avec un score CVSS de 9.4, affecte six actifs dont quatre sont exposés à Internet, avec des scores de risque compris entre 65,88 et 87,51, ce qui représente un danger élevé pour les services en production. Les actifs les plus critiques (niveau 5 et 4) comme web‑prod‑033 et web‑prod‑025 affichent les scores les plus élevés, augmentant la probabilité d’exploitation (EPS S = 0,32799) et nécessitant une réponse immédiate.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-1874) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2024-1874) · [ATT&CK T1190](https://attack.mitre.org/techniques/T1190) · [ATT&CK T1059](https://attack.mitre.org/techniques/T1059)

## 18. CVE-2024-38475 - 87.3/100
- CVSS 9.1 | EPSS 100.0 %
- Actifs : cms-prod-007, cms-prod-015, cms-prod-047, cms-prod-031, cms-staging-055
**Justification.** Score 87.3/100 : CVSS 9.1, EPSS 100.0 %, 7 actif(s) concerné(s), dont cms-prod-007 (criticité 3/5, internet).
**Analyse (rédigée par LLM, à relire).** La vulnérabilité CVE‑2024‑38475, classée CRITICAL avec un score CVSS de 9,1, touche 7 actifs dont la majorité sont exposés à Internet, ce qui génère un risque élevé de compromission. Avec un EPS‑S de 0,99957 et des scores de gravité atteignant 87,3, les systèmes à criticalité 3 sont particulièrement vulnérables à une exploitation probable.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-38475) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2024-38475)

## 19. CVE-2023-48795 - 87.14/100
- CVSS 5.9 | EPSS 94.4 %
- Actifs : web-prod-033, web-prod-025, cms-prod-007, web-prod-009, cms-prod-015
**Justification.** Score 87.14/100 : CVSS 5.9, EPSS 94.4 %, 60 actif(s) concerné(s), dont web-prod-033 (criticité 5/5, internet).
**Analyse (rédigée par LLM, à relire).** Le CVE‑2023‑48795, classé « MEDIUM » avec un CVSS de 5.9 et un score interne de 87.14, représente un risque important pour les 60 actifs du parc, dont cinq sont exposés directement à Internet. Ces cinq serveurs (web‑prod‑033, web‑prod‑025, cms‑prod‑007, web‑prod‑009 et cms‑prod‑015) affichent des scores de vulnérabilité compris entre 77.14 et 87.14, avec des niveaux de criticité de 3 à 5, ce qui augmente la probabilité d’exploitation (EPS = 0.94375).
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-48795) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2023-48795)

## 20. CVE-2021-40438 - 87.0/100
- CVSS 9.0 | EPSS 100.0 %
- Actifs : cms-prod-007, cms-prod-031
**Justification.** Score 87.0/100 : CVSS 9.0, EPSS 100.0 %, 2 actif(s) concerné(s), dont cms-prod-007 (criticité 3/5, internet).
**Analyse (rédigée par LLM, à relire).** La vulnérabilité CVE‑2021‑40438, classée CRITICAL avec un score CVSS de 9.0, touche deux serveurs exposés à Internet (cms‑prod‑007 et cms‑prod‑031) dont les scores de risque sont respectivement 87.0 et 82.0. Étant donné la criticité élevée de ces actifs (3 et 2) et un EPS S de 0.99999, la probabilité d’exploitation est très élevée, ce qui représente un risque majeur pour le parc.
**Sources** : [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-40438) · [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2021-40438)
