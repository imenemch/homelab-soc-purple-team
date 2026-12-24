# Durcissement initial et patch management — `dc-ad01`

## Contexte
Après la mise en place de la détection Purple Team (`100769`, `100625`, `100768`), un audit initial via **Wazuh SCA** (`CIS Microsoft Windows Server 2022 Benchmark v2.0.0`) et **Vulnerability Detection** a établi la baseline suivante sur le contrôleur de domaine **`dc-ad01`** :
- **Score CIS Benchmark** : **25 %** (`93` réussis / `266` échoués)
- **Vulnérabilités** : `3 528` High, `1 372` Medium, `19` Low

Un snapshot Proxmox a été créé avant toute modification.

## Contrainte matérielle & arbitrage
En raison d'un SSD hôte défaillant et d'un espace disque limité sur le pool Proxmox (`~26,5 Go` libres), le gros cumulatif OS (**`KB5122882`**) a été volontairement **différé** afin d'éviter une saturation ou un risque de corruption disque.

## 1. Mises à jour de sécurité appliquées
- **`KB890830`** — MSRT (installé)
- **`KB5139776`** — cumulatif sécurité .NET 3.5/4.8/4.8.1 (installé, enregistré `KB5137287`)
- **Microsoft Defender Antivirus platform** `v1.467.151.0` (~1,5 Go, installé)

## 2. Durcissement Active Directory
| Contrôle | Avant | Après |
| :--- | :--- | :--- |
| **SMBv1 serveur** | Disabled | Disabled (confirmé) |
| **`LmCompatibilityLevel`** | Non défini | **`5`** (NTLMv2 uniquement, refuse LM & NTLMv1) |
| **`NoLMHash`** | — | **`1`** |
| **`NtlmMinClient/ServerSec`** | — | **`0x20080000`** (NTLMv2 + 128 bits exigés) |
| **Longueur min. mot de passe** | `7` | **`14`** |
| **Seuil de verrouillage** | `0` (aucun) | **`5`** |
| **Durée / fenêtre verrouillage** | `30 min` | **`15 min`** |

> **Remarque SOC** : le verrouillage à 5 tentatives bloque le brute force classique sans rendre caduque la règle **Password Spraying (`100625`)**, qui cible plusieurs comptes avec une seule tentative par compte.

## 3. Résultats Wazuh (Avant / Après)
- **Score CIS Benchmark v2.0.0** : **25 %** (`93` réussis / `266` échoués) → **28 %** (`101` réussis / `258` échoués) (**+3 points**, +8 contrôles validés)
- **Vulnérabilités** : inchangées (`3 528` High) dans l'attente de l'installation différée de `KB5122882` après remplacement du SSD.

### Avant (`25 %`)
![Baseline dc-ad01 avant durcissement](../screenshots/dc-ad01-before-hardening.png)

### Après (`28 %`)
![dc-ad01 après durcissement](../screenshots/dc-ad01-after-hardening.png)
