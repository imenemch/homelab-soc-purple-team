# Honeytokens Active Directory — détection haute-fidélité (MITRE T1558.003 / T1078)

## Contexte & objectif
Suite logique du scénario [Kerberoasting](kerberoasting.md), cette phase met en place des **leurres (honeytokens)** dans Active Directory `lab.local`.

Un honeytoken est un objet **sans aucun usage légitime** : aucun service, script ou utilisateur réel ne doit jamais l'interroger. Toute interaction avec lui est donc, par construction, **malveillante ou le signe d'une reconnaissance** — ce qui en fait une détection à **zéro faux positif**, là où une règle générique (ex. `100769`) peut remonter du bruit.

- **Contrôleur de domaine** : `dc-ad01` (Windows Server 2022, audit avancé par GPO + Sysmon + agent Wazuh `v4.14.11`).
- **Principe** : exposer une cible « appétissante » pour un attaquant qui énumère les SPN (`GetUserSPNs`, Rubeus) ou les comptes privilégiés, et alerter en **priorité maximale (niveau 13)** à la moindre sollicitation.
- **Contrainte respectée** : aucune modification des règles de détection existantes (`100625`, `100768`, `100769`) ; uniquement des ajouts.

## 1. Comptes leurres créés sur `dc-ad01`

| Compte | Emplacement | État | Caractéristiques | Rôle de leurre |
| :--- | :--- | :--- | :--- | :--- |
| **`svc_backup_sql`** | `OU=ServiceAccounts,OU=CORP` | **Activé** | SPN `MSSQLSvc/db-prod-01.lab.local:1433`, mot de passe aléatoire **32 caractères non stocké**, `PasswordNeverExpires` | **Tripwire Kerberoasting** |
| **`adm.backup`** | `OU=Admins,OU=CORP` | **Désactivé** | Aucun groupe privilégié, description « Legacy backup domain administrator » | **Tripwire recon / tentative de connexion** |

Choix de conception :
- Le mot de passe du compte de service est **volontairement non enregistré** : personne ne doit s'en servir, et sa robustesse (32 car.) le rend incassable même s'il était roasté — la détection repose sur l'**événement `4769` lui-même**, pas sur le cassage.
- `adm.backup` est **désactivé** et hors de tout groupe à privilèges : il ne présente aucun risque réel, mais sa description et son nom « administrateur de sauvegarde historique » en font une cible crédible pour la reconnaissance.
- Un attribut `info=HONEYTOKEN - decoy account...` est posé sur les **deux comptes** comme marqueur interne, afin qu'un analyste identifie immédiatement leur nature.

```powershell
# Extrait — création du compte de service leurre
Add-Type -AssemblyName System.Web
$pw = ConvertTo-SecureString ([System.Web.Security.Membership]::GeneratePassword(32,10)) -AsPlainText -Force
New-ADUser -Name 'svc_backup_sql' -SamAccountName 'svc_backup_sql' `
  -Path 'OU=ServiceAccounts,OU=CORP,DC=lab,DC=local' `
  -AccountPassword $pw -Enabled $true -PasswordNeverExpires $true `
  -Description 'SQL Server backup service account (PROD db-prod-01) - do not modify' `
  -ServicePrincipalNames 'MSSQLSvc/db-prod-01.lab.local:1433' `
  -OtherAttributes @{info='HONEYTOKEN - decoy service account. Any Kerberos/TGS request is malicious.'}
```

## 2. Règles de détection Wazuh

Trois règles ajoutées dans [`wazuh-rules/local_rules.xml`](../wazuh-rules/local_rules.xml), toutes en **niveau 13**, chaînées pour **primer de façon déterministe** sur les règles génériques.

| ID | Déclencheur | Base / chaînage | MITRE |
| :---: | :--- | :--- | :--- |
| **`100790`** | Kerberoast **RC4** du leurre (`4769`, `0x17`, `serviceName=svc_backup_sql`) | enfant de **`100769`** (escalade de niveau 10 → 13) | `T1558.003` |
| **`100791`** | Demande de TGS `4769` **non-RC4** du leurre | enfant de `60106`, `ticketEncryptionType != 0x17` | `T1558.003` |
| **`100792`** | Connexion échouée `4625` sur `svc_backup_sql` **ou** `adm.backup` | enfant de `60122` | `T1078` |

```xml
<!-- HONEYTOKENS (comptes leurres svc_backup_sql / adm.backup) -->
<group name="windows,windows_security,honeytoken,">

  <!-- Kerberoasting RC4 du compte leurre : escalade de 100769 (niveau 10) vers 13 -->
  <rule id="100790" level="13">
    <if_sid>100769</if_sid>
    <field name="win.eventdata.serviceName" type="pcre2">(?i)^svc_backup_sql$</field>
    <description>HONEYTOKEN: Kerberoasting (RC4) du compte leurre $(win.eventdata.serviceName) par $(win.eventdata.targetUserName) depuis $(win.eventdata.ipAddress)</description>
    <options>no_full_log</options>
    <mitre><id>T1558.003</id></mitre>
    <group>honeytoken,kerberoasting,credential_access,</group>
  </rule>

  <!-- Demande de ticket de service (4769) non-RC4 pour le compte leurre -->
  <rule id="100791" level="13">
    <if_sid>60106</if_sid>
    <field name="win.system.eventID">^4769$</field>
    <field name="win.eventdata.serviceName" type="pcre2">(?i)^svc_backup_sql$</field>
    <field name="win.eventdata.ticketEncryptionType" negate="yes">^0x17$</field>
    <description>HONEYTOKEN: demande de ticket de service (4769) pour le compte leurre $(win.eventdata.serviceName) par $(win.eventdata.targetUserName) depuis $(win.eventdata.ipAddress)</description>
    <options>no_full_log</options>
    <mitre><id>T1558.003</id></mitre>
    <group>honeytoken,kerberoasting,credential_access,</group>
  </rule>

  <!-- Tentative de connexion echouee (4625) sur un compte leurre -->
  <rule id="100792" level="13">
    <if_sid>60122</if_sid>
    <field name="win.eventdata.targetUserName" type="pcre2">(?i)^(svc_backup_sql|adm\.backup)$</field>
    <description>HONEYTOKEN: tentative de connexion echouee (4625) sur le compte leurre $(win.eventdata.targetUserName) depuis $(win.eventdata.ipAddress)</description>
    <options>no_full_log</options>
    <mitre><id>T1078</id></mitre>
    <group>honeytoken,authentication_failed,</group>
  </rule>

</group>
```

### Pourquoi deux règles pour le `4769` ?
Un attaquant utilisant `GetUserSPNs`/Rubeus demande par défaut un ticket **RC4 (`0x17`)**, car il est crackable hors ligne. Mais un attaquant prudent peut forcer de l'**AES**. Le chaînage couvre les deux cas de façon **déterministe** :
- **RC4** → `60106` → `100769` (match RC4) → enfant **`100790`** (niveau 13).
- **non-RC4** → `60106` → `100769` ne matche pas → frère **`100791`** (niveau 13).

Dans les deux cas, un roast du leurre remonte en niveau 13, tandis que le Kerberoasting d'un **vrai** compte de service continue de déclencher `100769` (niveau 10) sans interférence.

## 3. Test contrôlé (Purple Team)
Validation par une **unique** demande de ticket Kerberos pour le SPN du leurre, exécutée dans le contexte `SYSTEM` du DC (qui dispose d'un TGT) :

```powershell
Add-Type -AssemblyName System.IdentityModel
New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken `
  -ArgumentList 'MSSQLSvc/db-prod-01.lab.local:1433'
```

**Événement généré** : `Event ID 4769`, `serviceName=svc_backup_sql`, chiffrement **RC4 `0x17`**, à **14:39:18**.

**Alerte remontée dans Wazuh** :

| Champ | Valeur |
| :--- | :--- |
| `rule.id` | **`100790`** |
| `rule.level` | **`13`** |
| `rule.mitre.technique` | `Kerberoasting` |
| `agent.name` | `dc-ad01` |
| `description` | `HONEYTOKEN: Kerberoasting (RC4) du compte leurre svc_backup_sql par DC-AD01$@LAB.LOCAL depuis ::1` |

> La requête de test ayant été émise localement par le compte machine, l'IP source est `::1` (loopback). En conditions réelles, ce champ porterait l'IP de la station de l'attaquant — pivot immédiat pour le triage.

La chaîne complète **DC → agent → manager → alerte niveau 13** est donc validée de bout en bout.

## 4. Réponse à incident (recommandations SOC)
Une alerte `100790`/`100791`/`100792` doit être traitée comme un **incident à forte confiance** (pas de faux positif attendu) :

1. **Triage immédiat** — confirmer qu'il s'agit bien d'un compte leurre (attribut `info=HONEYTOKEN`). Relever l'**IP source** (`win.eventdata.ipAddress`) et le **compte demandeur** (`win.eventdata.targetUserName`).
2. **Isolation de la source** — isoler la machine à l'origine de la requête (segment réseau / EDR). Dans l'architecture VLAN cible, l'attaquant est confiné au VLAN `RED-LAB (50)` ; vérifier qu'aucune requête leurre ne provienne des VLAN légitimes.
3. **Chasse associée** — rechercher, pour la même IP / le même compte demandeur, sur une fenêtre élargie :
   - autres `4769` (énumération de plusieurs SPN = Kerberoasting de masse),
   - `4624`/`4625` (connexions réussies ou échouées = mouvement latéral ou spray),
   - `4768` (demandes de TGT = pré-requis à la demande de TGS),
   - requêtes LDAP suspectes recherchant des SPN (`serviceprincipalname=*`).
4. **Vérification du périmètre** — s'assurer qu'aucun **vrai** compte de service (`svc_sql`) n'a été roasté dans la même séquence (corrélation avec `100769`).
5. **Préserver le leurre** — ne **pas** supprimer ni désactiver le honeytoken après une alerte : il reste utile pour observer la progression de l'attaquant. Conserver l'alerte et les events bruts pour l'analyse forensique.

## Techniques MITRE ATT&CK couvertes
- **T1558.003** — Steal or Forge Kerberos Tickets: Kerberoasting
- **T1078** — Valid Accounts (tentative d'usage d'un compte leurre)

---
*Voir aussi : [Kerberoasting](kerberoasting.md) · [AS-REP Roasting](asrep-roasting.md) · [Durcissement `dc-ad01`](hardening-dc-ad01.md) · [Runbook de segmentation VLAN](../architecture/runbook-vlan-lab.md)*

## Preuve visuelle

![Alerte Honeytoken 100790](../screenshots/honeytoken-100790-alert.png)
