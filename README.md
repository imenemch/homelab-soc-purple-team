# Homelab SOC / Purple Team — Proxmox, Active Directory & Wazuh

Portfolio technique documentant la mise en place d'un laboratoire **Active Directory** supervisé par **Wazuh 4.14**, la simulation d'attaques **MITRE ATT&CK**, le développement de règles de détection personnalisées et les remédiations associées.

## Architecture du lab

| Composant | Rôle | Détails |
| :--- | :--- | :--- |
| **Proxmox VE** | Hyperviseur | `192.168.8.10` |
| **`dc-ad01`** | Contrôleur de domaine Active Directory (`lab.local`) | `192.168.8.30` — Windows Server 2022 Standard Evaluation, agent Wazuh `v4.14.11`, Sysmon, QEMU Guest Agent |
| **`wazuh-siem`** | Manager SIEM + Indexer + Dashboard | `192.168.8.20` — Wazuh 4.14 (8 462 règles actives), rétention ISM 30 jours |

## Scénarios Purple Team validés

Toutes les règles personnalisées sont définies dans [`wazuh-rules/local_rules.xml`](wazuh-rules/local_rules.xml).

| ID Règle | Scénario | Technique MITRE ATT&CK | Logique de détection | Write-up |
| :---: | :--- | :--- | :--- | :--- |
| **`100769`** | Kerberoasting | `T1558.003` | Event ID `4769` avec chiffrement RC4 (`0x17`) | [kerberoasting.md](scenarios/kerberoasting.md) |
| **`100625`** | Password Spraying | `T1110.003` | 5 échecs `4625` (`60122`) en 120 s sur des comptes différents depuis la même IP | [password-spraying.md](scenarios/password-spraying.md) |
| **`100768`** | AS-REP Roasting | `T1558.004` | Event ID `4768` réussi avec `preAuthType=0` et RC4 (`0x17`) | [asrep-roasting.md](scenarios/asrep-roasting.md) |
| **`100790`–`100792`** | Honeytokens AD | `T1558.003` / `T1078` | Toute requête (`4769`/`4625`) sur les comptes leurres `svc_backup_sql` / `adm.backup` — **détection à zéro faux positif**, niveau 13 | [honeytokens-ad.md](scenarios/honeytokens-ad.md) |

## Durcissement & patch management

Durcissement initial du contrôleur de domaine (NTLMv2 uniquement, politique de mots de passe/verrouillage, mises à jour de sécurité, SMBv1 désactivé) et audit **CIS Microsoft Windows Server 2022 Benchmark v2.0.0** : score **25 % → 28 %** (`+8` contrôles validés). Le gros cumulatif OS `KB5122882` est volontairement différé (SSD hôte défaillant). Write-up complet et captures **Avant / Après** : [hardening-dc-ad01.md](scenarios/hardening-dc-ad01.md).

## Architecture réseau

Plan de **segmentation VLAN** (`10` MGMT / `20` AD-SERVERS / `30` SOC / `40` WORKSTATIONS / `50` RED-LAB), **matrice de pare-feu inter-VLAN** et **runbook de bascule prêt à exécuter** (phases, tests de validation GO/NO-GO, rollback par étape) : [runbook-vlan-lab.md](architecture/runbook-vlan-lab.md). À appliquer après remplacement du SSD hôte.

## Structure du dépôt

- `scenarios/` : write-ups détaillés (contexte, attaque, détection, remédiation, durcissement)
- `architecture/` : plans d'architecture et runbooks d'exploitation (segmentation VLAN)
- `wazuh-rules/` : règles personnalisées Wazuh (`local_rules.xml`)
- `screenshots/` : preuves visuelles des alertes (`100769`, `100625`, `100768`) et des audits CIS (Avant / Après)

## Prochaines étapes (roadmap)

1. **Remplacement du SSD hôte Proxmox** (défaillant : secteurs réalloués + erreurs non corrigées) et extension du pool `local-lvm`.
2. **Installation de `KB5122882`** (cumulatif OS différé) → réduction des `3 528` vulnérabilités High.
3. **Application du runbook de segmentation VLAN** (10/20/30/40/50 + pare-feu inter-VLAN).
4. **Déploiement de Suricata** sur `vmbr0` (IDS réseau, `eve.json` → Wazuh).
5. **Ajout d'un poste client Windows** (VLAN WORKSTATIONS) et simulation d'attaques via **Atomic Red Team**.
