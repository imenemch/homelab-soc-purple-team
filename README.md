# Homelab SOC / Purple Team — Proxmox, Active Directory & Wazuh

Laboratoire isolé de **détection d'intrusions** et de **simulation d'attaques** (Purple Team) conçu pour pratiquer l'ingénierie de détection, l'analyse de journaux Windows et le durcissement Active Directory.

## Architecture
- **Hyperviseur** : Proxmox VE isolé derrière un routeur dédié (aucun port exposé sur Internet, accès distant via Tailscale Subnet Router).
- **SIEM / XDR** : Wazuh 4.14 (Manager, Indexer, Dashboard all-in-one) sous Ubuntu Server 24.04.
- **Contrôleur de domaine** : Windows Server 2022 (`lab.local`), stratégie d'audit avancée par GPO, **Sysmon** (config SwiftOnSecurity), agent Wazuh actif.
- **Optimisation** : Filtrage du bruit à la source (Event ID `4673` exclu côté agent pour préserver l'indexer).

## Règles de détection personnalisées (`wazuh-rules/local_rules.xml`)

| Règle | Niveau | Événement Windows | MITRE ATT&CK | Objectif |
| :--- | :---: | :--- | :--- | :--- |
| **`100769`** | **10** | `4769` (TGS RC4 `0x17`) | `T1558.003` (Kerberoasting) | Détecte les demandes de tickets Kerberos RC4 hors comptes machines (`$`) et `krbtgt` |
| **`100724`** | **8** | `4724` (Password Reset) | `T1098` (Account Manipulation) | Trace les réinitialisations de mots de passe AD (absentes des règles Wazuh par défaut) |

## Scénarios documentés
- **[Détection et remédiation du Kerberoasting (`T1558.003`)](scenarios/kerberoasting.md)** : simulation `klist get`, création de la règle `100769` rattachée à `if_sid 60106`, validation en conditions réelles puis remédiation **AES-256 (`0x12`)**.

## Preuves visuelles
### Alerte `100769` — Kerberoasting détecté dans Threat Hunting
![Alerte Wazuh 100769](screenshots/alert-100769.png)

### Détail de la règle personnalisée `100769` (MITRE / PCI DSS / NIST)
![Détail règle 100769](screenshots/rule-100769-details.jpg)
