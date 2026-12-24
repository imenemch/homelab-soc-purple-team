# Runbook de bascule VLAN — Homelab SOC / Purple Team `lab.local`

> Document d'architecture et d'exploitation — **procédure de migration d'un réseau à plat vers une segmentation VLAN**.
> Environnement de laboratoire (comptes et données de test). Rédigé le 2026-12-24.

---

## 1. Contexte

Homelab de détection (SOC / Purple Team) hébergé sur un hôte **Proxmox VE** mono-serveur :

| Composant | Rôle | OS |
|---|---|---|
| `pve` (hôte) | Hyperviseur Proxmox VE | Debian/PVE |
| VM 101 `wazuh-siem` | SIEM Wazuh 4.14 (manager / indexer / dashboard) | Ubuntu 24.04 |
| VM 102 `dc-ad01` | Contrôleur de domaine Active Directory `lab.local`, DNS | Windows Server 2022 |

Passerelle / routeur : équipement **UniFi** (supporte 802.1Q, routage inter-VLAN et pare-feu L3).

**Objectif** : passer d'un réseau **à plat `192.168.8.0/24`** à une **segmentation VLAN** (management / serveurs AD / SOC / postes / red-team), afin de :
- isoler le SIEM et l'hyperviseur de la zone « attaquant » ;
- se rapprocher d'une architecture réaliste et auditable (défense en profondeur) ;
- préparer l'ajout d'un capteur réseau (Suricata) ultérieur.

### Contrainte matérielle importante
Le SSD de l'hôte est **défaillant** et le pool `local-lvm` est à **~84,6 %**. Conséquences intégrées à ce runbook :
- **pas de nouveaux snapshots VM volumineux** (on s'appuie sur des sauvegardes de configuration) ;
- **Suricata** et le passage du management en VLAN 10 sont **reportés après remplacement du SSD** ;
- la bascule VLAN elle-même n'écrit quasiment rien sur disque → sans risque de ce côté.

---

## 2. Topologie

### État actuel (à plat)
| Hôte | IP | Interface Proxmox |
|---|---|---|
| pve (mgmt) | `192.168.8.10` | `vmbr0` (pont simple sur `nic0`, non VLAN-aware) |
| wazuh-siem (VM 101) | `192.168.8.20` | `net0` virtio, MAC `BC:24:11:84:55:51`, `firewall=1` |
| dc-ad01 (VM 102) | `192.168.8.30` | `net0` e1000, MAC `BC:24:11:56:A8:30` |
| Passerelle | `192.168.8.1` | UniFi |

Un seul agent Wazuh enrôlé : `001 dc-ad01` (enregistré avec IP = **`any`** → un changement d'IP ne casse pas l'enrôlement). L'agent pointe vers le manager `192.168.8.20:1514/tcp`.

### État cible (segmenté)
| VLAN | Nom | Sous-réseau | Passerelle | Contenu |
|---|---|---|---|---|
| **10** | MGMT | `192.168.10.0/24` | `.10.1` | Hôte Proxmox (8006), poste admin |
| **20** | AD-SERVERS | `192.168.20.0/24` | `.20.1` | `dc-ad01` (DC, DNS, Kerberos), futurs serveurs membres |
| **30** | SOC | `192.168.30.0/24` | `.30.1` | `wazuh-siem`, futur capteur Suricata |
| **40** | WORKSTATIONS | `192.168.40.0/24` | `.40.1` | Clients Windows joints au domaine (victimes) |
| **50** | RED-LAB | `192.168.50.0/24` | `.50.1` | Attaquant (Kali), bac à détonation — fortement filtré |

### Adresses cibles des hôtes existants
| Hôte | Actuel | Cible | Tag VLAN (NIC) |
|---|---|---|---|
| pve (mgmt) | `192.168.8.10` | reste `.8.10` pendant la bascule (VLAN natif), puis `192.168.10.2` | VLAN 10 (Phase 6) |
| dc-ad01 | `192.168.8.30` | `192.168.20.10/24`, gw `.20.1` | **net0 → 20** |
| wazuh-siem | `192.168.8.20` | `192.168.30.10/24`, gw `.30.1` | **net0 → 30** |
| Agent 001 → manager | `192.168.8.20` | `192.168.30.10` | — |

---

## 3. Matrice de pare-feu inter-VLAN

Règles **à autoriser** ; tout le reste en *deny* par défaut.

| Source → Destination | Ports | Raison |
|---|---|---|
| MGMT (10) → tous | 22, 3389, 443, 8006, 55000, ICMP | Administration |
| WORKSTATIONS (40) → AD (20) | 53, 88, 135, 389, 445, 464, 636, 3268/3269, 123 | DNS, Kerberos, LDAP, SMB, jonction domaine |
| WORKSTATIONS (40) → SOC (30) | 1514, 1515/TCP | Enrôlement + events agent Wazuh |
| AD (20) → SOC (30) | 1514, 1515/TCP | Agent Wazuh du DC → manager |
| AD (20) → Internet | 80, 443 | Windows Update / WSUS — *optionnel, contrôlé* |
| **RED-LAB (50) → AD (20) + WORKSTATIONS (40)** | tous | **Simulation d'attaque (objectif du labo)** |
| RED-LAB (50) → MGMT (10) | — | **DENY** (l'attaquant ne touche pas l'hyperviseur) |
| RED-LAB (50) → SOC (30) | — | **DENY** (l'attaquant ne tripote pas le SIEM) |
| RED-LAB (50) → Internet | — | **DENY** (ou C2 interne uniquement) |

---

## 4. Règles d'or de la bascule

1. **Toute action notée `[CONSOLE]` se fait depuis la console Proxmox** (noVNC ou écran physique), jamais en SSH seul — une erreur réseau couperait l'accès distant de façon non récupérable.
2. **Pas de nouveaux gros snapshots VM** (pool à 84,6 % sur SSD défaillant). Les points de retour reposent sur des **sauvegardes de configuration**.
3. On avance **palier par palier** : chaque phase a un **critère GO** ; si le test échoue → **rollback de la phase** avant de continuer.
4. Prévoir une **fenêtre de maintenance** pour les Phases 3–4 (brève coupure de supervision du DC, normale).

---

## 5. Phases

### Phase 0 — Préparation (aucune coupure, aucun risque)

**Actions**
```bash
# Sauvegardes de config (hôte + VMs) — à copier hors de l'hôte
ssh root@192.168.8.10 "cp -p /etc/network/interfaces /etc/network/interfaces.bak-$(date +%Y%m%d); \
  qm config 101 > /root/vm101-net.bak; qm config 102 > /root/vm102-net.bak"
# wazuh : sauvegarde netplan + ossec.conf
ssh root@192.168.8.10 "ssh root@192.168.8.20 'cp -rp /etc/netplan /root/netplan.bak-$(date +%Y%m%d); ls /etc/netplan'"
```
- DC : noter `Get-NetAdapter | fl Name,InterfaceDescription` (alias exact) et sauvegarder `C:\Program Files (x86)\ossec-agent\ossec.conf`.
- **UniFi** : créer les réseaux VLAN 10/20/30/40/50 (+ DHCP/réservations) et les **règles de pare-feu** (§3) — **sans encore trunker** le port de l'hôte.

**Tests de validation**
- Les 5 réseaux apparaissent dans UniFi ; aucune modif sur le port Proxmox.
- `ssh root@192.168.8.10 "qm list"` → 101 et 102 `running`.

**Critère GO** : sauvegardes présentes + VLAN/FW définis côté UniFi.
**Rollback** : rien à défaire.

---

### Phase 1 — `vmbr0` en VLAN-aware `[CONSOLE]`

Option B retenue pour la bascule : on ne touche **pas** l'IP du host (management maintenu sur le VLAN natif).

**Actions**
```bash
grep -q 'bridge-vlan-aware' /etc/network/interfaces || \
  sed -i '/^\tbridge-fd 0$/a \\tbridge-vlan-aware yes\n\tbridge-vids 2-4094' /etc/network/interfaces
ifreload -a
```

Bloc `vmbr0` résultant :
```
auto vmbr0
iface vmbr0 inet static
	address 192.168.8.10/24
	gateway 192.168.8.1
	bridge-ports nic0
	bridge-stp off
	bridge-fd 0
	bridge-vlan-aware yes
	bridge-vids 2-4094
```

**Tests de validation**
```bash
cat /sys/class/net/vmbr0/bridge/vlan_filtering   # 0 -> 1
ping -c2 192.168.8.1                             # passerelle OK
ping -c2 192.168.8.20 && ping -c2 192.168.8.30   # VMs encore joignables (PVID1 untagged)
qm list
```

**Critère GO** : `vlan_filtering=1` **et** host + 2 VMs toujours joignables.
**Rollback** : `cp -p /etc/network/interfaces.bak-AAAAMMJJ /etc/network/interfaces && ifreload -a`.

---

### Phase 2 — Trunk côté UniFi `[CONSOLE recommandé]`

**Actions**
- Passer le port du switch/gateway relié à l'hôte en **TRUNK** : VLAN taggés 10,20,30,40,50 ; **VLAN natif = le LAN actuel** (`192.168.8.0/24`), pour que l'untagged (host + VMs non taguées) continue.

**Tests de validation**
```bash
ping -c2 192.168.8.1 ; ping -c2 192.168.8.20 ; ping -c2 192.168.8.30
```
**Critère GO** : host + VMs toujours joignables après passage en trunk.
**Rollback** : repasser le port UniFi en *access* sur le LAN d'origine.

---

### Phase 3 — Bascule des serveurs (DC + Wazuh) — *fenêtre de maintenance* `[CONSOLE]`

On déplace les **deux serveurs dans la même fenêtre** (un seul agent à repointer). Coupure de supervision du DC de quelques minutes = normale.

#### 3a. Taguer les NIC (Proxmox — MAC / modèle / firewall préservés)
```bash
qm set 101 -net0 virtio=BC:24:11:84:55:51,bridge=vmbr0,firewall=1,tag=30
qm set 102 -net0 e1000=BC:24:11:56:A8:30,bridge=vmbr0,tag=20
```

#### 3b. Nouvelle IP wazuh-siem `[CONSOLE VM 101]`
Netplan — confirmer le nom de fichier (`ls /etc/netplan`) et l'interface (`ip -br a`, ex. `ens18`) :
```yaml
# /etc/netplan/00-installer-config.yaml  (exemple)
network:
  version: 2
  ethernets:
    ens18:
      addresses: [192.168.30.10/24]
      routes: [{to: default, via: 192.168.30.1}]
      nameservers: {addresses: [192.168.20.10]}   # DNS = DC
```
```bash
netplan apply
```

#### 3c. Nouvelle IP dc-ad01 `[CONSOLE VM 102]`
PowerShell — confirmer l'alias (`Get-NetAdapter`) :
```powershell
$if='Ethernet'                                   # <-- adapter si besoin
Remove-NetIPAddress -InterfaceAlias $if -Confirm:$false
Remove-NetRoute -InterfaceAlias $if -DestinationPrefix 0.0.0.0/0 -Confirm:$false -ErrorAction SilentlyContinue
New-NetIPAddress -InterfaceAlias $if -IPAddress 192.168.20.10 -PrefixLength 24 -DefaultGateway 192.168.20.1
Set-DnsClientServerAddress -InterfaceAlias $if -ServerAddresses 127.0.0.1
ipconfig /registerdns ; Restart-Service Netlogon
```

#### 3d. Repointer l'agent Wazuh du DC `[VM 102]`
Éditer `C:\Program Files (x86)\ossec-agent\ossec.conf` :
`<address>192.168.8.20</address>` → `<address>192.168.30.10</address>`, puis :
```powershell
Restart-Service WazuhSvc
```

#### 3e. UniFi
Option 6 (DNS) du DHCP VLAN 40 = `192.168.20.10` ; vérifier la règle **VLAN20 → VLAN30 : 1514/1515** autorisée.

**Tests de validation**
```powershell
# Sur dc-ad01
ipconfig | findstr 192.168.20.10
dcdiag /test:DNS /q
nltest /dsgetdc:lab.local
Test-NetConnection 192.168.30.10 -Port 1514        # TcpTestSucceeded = True
```
```bash
# Sur wazuh-siem
ping -c2 192.168.30.1
grep -a "Connected to the server" /var/ossec/logs/ossec.log | tail -1
cat /var/ossec/etc/client.keys                      # agent 001 présent
```
- **Dashboard Wazuh** joignable depuis le poste MGMT sur `https://192.168.30.10`, agent `dc-ad01` repasse **Active**.
- **Test de détection bout-en-bout** : relancer une demande de ticket Kerberos sur le honeytoken `svc_backup_sql` → l'alerte **100790/100791** (niveau 13) remonte avec la nouvelle IP. Valide toute la chaîne DC → manager après bascule.

**Critère GO** : DC résout le DNS + agent `Active` + alerte de test reçue.
**Rollback** (ordre inverse) : `qm set` sans `tag=` (restaurer depuis `vm10x-net.bak`), restaurer netplan / `ossec.conf` / IP du DC, UniFi DHCP DNS → ancienne IP.

---

### Phase 4 — Clients (VLAN 40)

**Actions** : taguer les postes de test en VLAN 40 (DHCP, DNS = `192.168.20.10`). Installer l'agent Wazuh pointant vers `192.168.30.10` si souhaité.

**Tests de validation**
```powershell
nslookup lab.local                           # résout via le DC
Test-NetConnection 192.168.20.10 -Port 445   # SMB / jonction domaine OK
# générer un échec de logon volontaire -> doit apparaître dans Wazuh (règle 60122 / 100625 si spray)
```
**Critère GO** : client joint au domaine + event visible dans Wazuh.
**Rollback** : remettre le poste sur l'ancien LAN.

---

### Phase 5 — Red-Lab (VLAN 50, attaquant)

**Actions** : placer Kali en VLAN 50.

**Tests de validation** (le pare-feu doit AUTORISER l'attaque mais PROTÉGER l'infra)
```bash
# Depuis Kali (192.168.50.x) :
ping 192.168.20.10   && echo "AD joignable (attendu: OUI)"
ping 192.168.40.10   && echo "client joignable (attendu: OUI)"
ping 192.168.30.10   ; echo "SOC (attendu: BLOQUÉ)"
ping 192.168.10.2    ; echo "MGMT/Proxmox (attendu: BLOQUÉ)"
nmap -Pn -p1514 192.168.30.10   # attendu: filtered/closed
```
**Critère GO** : AD/clients atteignables depuis Kali, **SOC + MGMT bloqués**.
**Rollback** : retirer Kali du VLAN 50.

---

### Phase 6 — (Plus tard) Management Proxmox en VLAN 10 `[CONSOLE]`

Quand tout est stable, basculer l'hôte en VLAN 10 (sous-interface dédiée) :
```
auto vmbr0.10
iface vmbr0.10 inet static
	address 192.168.10.2/24
	gateway 192.168.10.1
# retirer alors address/gateway du bloc vmbr0 (pont pur vlan-aware)
```
Puis retirer le VLAN natif « LAN d'origine » du trunk. **À faire en dernier**, console obligatoire, rollback via `interfaces.bak`.

---

## 6. Récapitulatif des points de retour

| Phase | Rollback |
|---|---|
| 1 | restaurer `interfaces.bak` + `ifreload -a` |
| 2 | port UniFi → access LAN d'origine |
| 3 | `qm set` sans `tag=` + restaurer netplan / `ossec.conf` / IP DC + DHCP DNS |
| 4–5 | remettre postes / Kali sur ancien segment |
| 6 | restaurer `interfaces.bak` |

---

## 7. À faire après remplacement du SSD
- Déploiement **Suricata** sur l'hôte en écoute `vmbr0` (voit tout le trafic inter-VM, pas de port miroir nécessaire sur hôte mono-serveur), `eve.json` → Wazuh.
- Phase 6 (management en VLAN 10).
- Extension du pool `local-lvm` une fois le disque sain.

---

*Runbook de référence — à relire et valider avant exécution. Chaque critère GO doit être satisfait avant de passer à la phase suivante.*
