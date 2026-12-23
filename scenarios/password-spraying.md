# Détection du Password Spraying (MITRE T1110.003)

## Contexte
Simulation d'une attaque par **Password Spraying** sur Active Directory (`dc-ad01`, `lab.local`) pour distinguer une attaque horizontale (plusieurs comptes ciblés avec peu de tentatives) d'un brute force classique déjà couvert par la règle Wazuh intégrée `60204`.

## 1. Phase offensive (simulation)
6 tentatives de connexion SMB vers le contrôleur de domaine avec des comptes inexistants (`spray.test1` à `spray.test6`) afin de générer des **Event ID `4625`** sans verrouiller de compte réel.

## 2. Ingénierie de détection (Wazuh)
Règle personnalisée **`100625`** (niveau 10, `T1110.003`) dans `wazuh-rules/local_rules.xml` :
- Déclenchement après **5 échecs `4625` (règle intégrée `60122`) en 120 secondes**.
- Corrélation depuis la même adresse IP sur **des comptes différents**.

## 3. Preuve visuelle
![Alerte Wazuh 100625](../screenshots/alert-100625.png)
