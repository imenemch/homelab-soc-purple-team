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

## Structure du dépôt

- `scenarios/` : write-ups détaillés (contexte, attaque, détection, remédiation)
- `wazuh-rules/` : règles personnalisées Wazuh (`local_rules.xml`)
- `screenshots/` : preuves visuelles des alertes (`100769`, `100625`, `100768`)

## Prochaines étapes

- Mises à jour Windows Server & QEMU Guest Agent sur `dc-ad01` (réduction des vulnérabilités)
- Durcissement Active Directory par GPO (amélioration du score CIS Benchmark v2.0.0, baseline actuelle : 25 %)
- Ajout de notifications temps réel sur les alertes de niveau 10+
