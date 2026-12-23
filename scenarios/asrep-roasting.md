# Détection et remédiation de l'AS-REP Roasting (MITRE T1558.004)

## Contexte
Création d'un compte de test dédié (`asrep.test` dans `OU=ServiceAccounts,OU=CORP,DC=lab,DC=local`) avec l'option **`DoesNotRequirePreAuth = True`** et chiffrement **RC4** par défaut (`msDS-SupportedEncryptionTypes = 0`).

## 1. Phase offensive (simulation)
Depuis la VM Linux (`wazuh-siem`), avec **`impacket-GetNPUsers`** (installé dans un venv Python isolé) :

```bash
GetNPUsers.py lab.local/asrep.test -no-pass -dc-ip <IP_DC> -format hashcat
