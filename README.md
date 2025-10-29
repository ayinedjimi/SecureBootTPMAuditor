# 🚀 SecureBootTPMAuditor


**Développé par**: Ayi NEDJIMI Consultants
**Version**: 1.0

# 🚀 Créer une VM avec vTPM (nécessite Windows Server 2016+ ou Windows 10 1607+)

# 🚀 Sur une VM Hyper-V

# 🚀 Sur système physique: accéder au BIOS/UEFI et activer Secure Boot

## 📋 Description

SecureBootTPMAuditor est un outil d'audit complet de la sécurité matérielle et firmware sous Windows. Il vérifie l'état de Secure Boot (UEFI), la présence et version du TPM (Trusted Platform Module), les registres PCR, les fonctionnalités VBS/HVCI (Device Guard), et l'état de chiffrement BitLocker.

### Fonctionnalités principales

- **Secure Boot** : Vérification de l'activation UEFI via registre système
- **TPM (Trusted Platform Module)** :
  - Détection de présence
  - Version (1.2 / 2.0)
  - Informations fabricant
- **PCRs (Platform Configuration Registers)** :
  - Lecture des valeurs actuelles
  - Support de comparaison avec baseline
- **VBS (Virtualization-Based Security)** : État Device Guard
- **HVCI (Hypervisor-protected Code Integrity)** : Protection mémoire noyau
- **BitLocker** :
  - Énumération des volumes
  - État de chiffrement par volume
  - Comptage des protecteurs de clés
- **Recommandations** : Conseils de configuration par composant
- **Export CSV** : Rapport d'audit complet avec encodage UTF-8
- **Logging détaillé** : Traçabilité complète dans %TEMP%


## 📌 Prérequis

- **OS** : Windows 10 1607+ ou Windows Server 2016+
- **Privilèges** : Administrateur (requis pour WMI et TBS)
- **Matériel** :
  - Firmware UEFI (pour Secure Boot)
  - TPM 1.2 ou 2.0 (recommandé)
  - CPU avec support virtualisation (pour VBS/HVCI)
- **Compilateur** : Visual Studio 2019/2022 avec SDK Windows 10+


## Compilation

1. Ouvrez **Developer Command Prompt for VS**
2. Naviguez vers le répertoire du projet
3. Exécutez :

```batch
go.bat
```

Le script compile avec :
- `/EHsc` : Gestion exceptions C++
- `/W4` : Warnings niveau 4
- `/std:c++17` : Standard C++17
- `/D _WIN32_DCOM` : Support COM/WMI
- Libs : `wbemuuid.lib`, `tbs.lib`, `advapi32.lib`, `ole32.lib`, `oleaut32.lib`, `comctl32.lib`


# 🚀 Vérifier support matériel

# 🚀 Activer dans BIOS: Intel VT-x/VT-d ou AMD-V/AMD-Vi

## 🚀 Utilisation

### Lancement

```batch
SecureBootTPMAuditor.exe
```

**Important** : Exécutez en tant qu'administrateur (obligatoire pour accès TPM et WMI BitLocker).

### Interface

L'interface affiche une ListView avec les colonnes suivantes :

| Colonne | Description |
|---------|-------------|
| **Composant** | Nom de la fonctionnalité de sécurité |
| **État** | Activé / Désactivé / Présent / Absent |
| **Version** | Version du composant (si applicable) |
| **Détails** | Informations techniques complémentaires |
| **Recommandations** | Actions suggérées |

### Boutons de contrôle

- **Auditer** : Lance la vérification de tous les composants
- **Exporter Rapport** : Sauvegarde les résultats en CSV UTF-8
- **Comparer Baseline PCR** : Compare les PCRs actuels avec un fichier de référence

### Interprétation des résultats

#### Secure Boot

| État | Signification | Action |
|------|---------------|--------|
| **Activé** | Secure Boot UEFI fonctionnel | Aucune action |
| **Désactivé** | Secure Boot disponible mais éteint | Activer dans BIOS/UEFI |
| **Non disponible** | Système BIOS Legacy | Convertir en UEFI (mbr2gpt.exe) |

#### TPM

| État | Signification | Action |
|------|---------------|--------|
| **Présent - v2.0** | Configuration optimale | Aucune action |
| **Présent - v1.2** | TPM ancien | Mettre à niveau firmware si possible |
| **Absent** | Pas de TPM détecté | Activer dans BIOS ou installer module |

#### VBS/HVCI

| État | Signification | Action |
|------|---------------|--------|
| **Activé** | Protection hyperviseur active | Maintenir la configuration |
| **Désactivé** | Fonctionnalité disponible mais inactive | Activer via GPO ou Intune |
| **Non disponible** | Matériel incompatible | Vérifier support SLAT/IOMMU |

#### BitLocker

| État | Signification | Action |
|------|---------------|--------|
| **Tous volumes chiffrés** | Configuration sécurisée | Sauvegarder clés de récupération |
| **Partiellement chiffré** | Protection incomplète | Chiffrer volumes restants |
| **Aucun chiffrement** | Disques non protégés | Activer BitLocker (critique) |


## Environnement LAB-CONTROLLED

**AVERTISSEMENT** : Cet outil est destiné **uniquement** aux environnements de test, développement et audit interne.

### Limitations d'usage

- **Interdiction** : Auditer des systèmes sans autorisation écrite
- **Conformité** : Respecter les politiques de sécurité organisationnelles
- **Données sensibles** : Les rapports peuvent contenir des informations système critiques

### Configuration de test recommandée

#### Machine virtuelle Hyper-V avec TPM

```powershell
New-VM -Name "TestVM" -Generation 2 -MemoryStartupBytes 4GB
Set-VMSecurity -VMName "TestVM" -VirtualizationBasedSecurityOptOut $false
Set-VMKeyProtector -VMName "TestVM" -NewLocalKeyProtector
Enable-VMTPM -VMName "TestVM"
```

#### Activer Secure Boot

```powershell
Set-VMFirmware -VMName "TestVM" -EnableSecureBoot On

```

#### Activer VBS et HVCI via GPO

```
Configuration ordinateur > Modèles d'administration >
Système > Device Guard >
Activer la sécurité basée sur la virtualisation
```


## Fichiers de log

Emplacement :
```
%TEMP%\WinTools_SecureBootTPMAuditor_log.txt
```

Format :
```
2025-01-15 11:45:23 - === Démarrage de SecureBootTPMAuditor ===
2025-01-15 11:45:24 - WMI initialisé avec succès
2025-01-15 11:45:24 - Secure Boot: Activé
2025-01-15 11:45:25 - TPM: Présent - Version: 2.0
2025-01-15 11:45:25 - PCRs: Lisible
2025-01-15 11:45:26 - VBS: Activé
2025-01-15 11:45:26 - HVCI: Activé
2025-01-15 11:45:27 - BitLocker: Tous volumes chiffrés
2025-01-15 11:45:27 - === Audit terminé ===
```


## Limitations techniques

1. **PCR Baseline** : La fonctionnalité de comparaison est un placeholder. L'implémentation complète nécessite l'extraction des 24 PCRs via `Tbsi_Get_TCG_Log()` et un parser de TCG Event Log.

2. **BitLocker WMI** : Nécessite l'espace de noms WMI `Root\CIMV2\Security\MicrosoftVolumeEncryption` qui n'existe que sur Windows Pro/Enterprise/Server.

3. **Virtualisation** : Dans une VM, certaines fonctionnalités (vTPM, vSecurity) peuvent ne pas refléter le matériel physique.

4. **Registry vs API** : La vérification de Secure Boot/VBS/HVCI utilise le registre. Pour un audit critique, valider via API système additionnelles.

5. **Permissions** : L'accès TBS et WMI nécessite des privilèges administrateur. L'outil échouera sans élévation.


## 🔧 Dépannage

### Erreur "Erreur d'initialisation WMI"

**Causes** :
- Pas de privilèges administrateur
- Service WMI arrêté

**Solution** :
```batch
REM Vérifier service WMI
sc query winmgmt

REM Démarrer si nécessaire
net start winmgmt

REM Relancer l'outil en tant qu'administrateur
```

### TPM "Absent ou désactivé"

**Causes** :
- TPM désactivé dans BIOS
- Firmware sans TPM

**Solution** :
1. Redémarrer et accéder au BIOS/UEFI
2. Chercher "Security" ou "TPM Configuration"
3. Activer "TPM Device" ou "Security Chip"
4. Sauvegarder et redémarrer

### BitLocker "Non disponible"

**Causes** :
- Windows Home (pas de BitLocker)
- WMI namespace manquant

**Solution** :
- Mettre à niveau vers Windows Pro/Enterprise
- Vérifier :
```powershell
Get-WmiObject -Namespace "Root\CIMV2\Security\MicrosoftVolumeEncryption" -Class Win32_EncryptableVolume -ErrorAction SilentlyContinue
```

### HVCI "Non disponible"

**Causes** :
- CPU sans support SLAT (Second Level Address Translation)
- Pas d'IOMMU/VT-d activé

**Solution** :
```powershell
Get-ComputerInfo | Select-Object HyperV*

```


## 🔒 Sécurité et Éthique

### Utilisation responsable

- **Autorisation** : N'auditez que vos propres systèmes ou avec mandat écrit
- **Confidentialité** : Les rapports contiennent des informations système sensibles
- **Stockage** : Protégez les exports CSV (peuvent révéler des vulnérabilités)

### Considérations de sécurité

- **Privilèges élevés** : L'outil nécessite des droits admin - vérifier l'intégrité du binaire
- **PCR Values** : Ne jamais partager publiquement (empreinte unique du système)
- **BitLocker Keys** : L'outil ne lit PAS les clés de récupération (sécurisées dans AD/Azure)

### Recommandations de durcissement

Basé sur les résultats d'audit, appliquer ces mesures :

1. **Secure Boot** : Toujours activé sur systèmes UEFI
2. **TPM 2.0** : Requis pour Windows 11 et protection BitLocker robuste
3. **VBS + HVCI** : Activer sur toutes les workstations/serveurs compatibles
4. **BitLocker** : Chiffrer TOUS les volumes avec clés sauvegardées dans AD/Azure AD


## Support

- **Email** : support@ayinedjimi-consultants.com
- **Documentation** :
  - [Secure Boot](https://learn.microsoft.com/windows-hardware/design/device-experiences/oem-secure-boot)
  - [TPM 2.0](https://trustedcomputinggroup.org/resource/tpm-library-specification/)
  - [VBS et Device Guard](https://learn.microsoft.com/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity)
  - [BitLocker](https://learn.microsoft.com/windows/security/operating-system-security/data-protection/bitlocker/)


## 📄 Licence

Copyright (c) 2025 Ayi NEDJIMI Consultants

Outil distribué à des fins éducatives et de recherche. Usage commercial soumis à licence.

- --

**Développé avec expertise par Ayi NEDJIMI Consultants**
*Sécurité matérielle et conformité Windows*


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>