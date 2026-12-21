# Détection et remédiation du Kerberoasting (MITRE T1558.003)

## Contexte
Dans le cadre de mon homelab SOC / Purple Team (Proxmox VE, Active Directory `lab.local`, Wazuh 4.14), j'ai déployé un scénario complet d'attaque, de détection et de remédiation autour du **Kerberoasting**.

- **Contrôleur de domaine** : Windows Server 2022 (audit avancé par GPO + Sysmon + agent Wazuh).
- **Cible** : Compte de service `svc_sql` (`OU=ServiceAccounts`) exposé avec le SPN `MSSQLSvc/sql01.lab.local:1433`.
- **Faiblesse initiale** : Attribut `msDS-SupportedEncryptionTypes` non défini, autorisant l'émission de tickets de service (TGS) chiffrés en **RC4-HMAC (`0x17`)**, vulnérables au cassage hors ligne.

## 1. Phase offensive (simulation)
Depuis le contrôleur de domaine, une demande de ticket Kerberos TGS a été émise pour le SPN de `svc_sql` :

```powershell
klist get MSSQLSvc/sql01.lab.local:1433
