# Detection Validation — Tests SIEM & Antivirus

Boîte à outils pour **valider que vos règles de détection fonctionnent** :
des tests **inoffensifs** qui « font sonner » les alertes AV / EDR / SIEM de
manière contrôlée, et un **classeur Excel de suivi** pour tracer chaque test et
sa remontée.

## ⚠ Avertissement

Ces tests sont conçus pour être **sans danger** (aucun code malveillant, aucune
désactivation de protection, aucun vol de données ; chaque artefact est
auto-nettoyé). Ils restent à n'exécuter **que sur des postes de test dédiés**,
**avec autorisation**, et **après avoir prévenu le SOC** — sans quoi vous
risquez de déclencher une réponse à incident inutile. Utilisation réservée à
votre propre environnement.

## Contenu

| Fichier | Rôle |
|---|---|
| `Invoke-DetectionTests.ps1` | Lance les tests inoffensifs et pré-remplit le journal |
| `Suivi_Tests_Detection.xlsx` | Classeur de suivi : journal, KPI, catalogue de ~40 tests |

## `Invoke-DetectionTests.ps1`

Exécute une série de tests bénins, chacun mappé à une technique **MITRE ATT&CK**,
qui déclenche une alerte puis se nettoie :

| Test | Technique | Déclenche |
|---|---|---|
| EICAR | T1204 | AV : `EICAR-Test-File` |
| AMSI | T1059.001 | Defender/AMSI : `AMSI Test Sample` |
| Discovery | T1087/T1082/T1016 | Règles de reconnaissance (whoami, net, nltest…) |
| FailedLogons | T1110 | Échecs d'authentification (event 4625) |
| RunKey | T1547.001 | Persistance clé Run (créée puis retirée) |
| SchTask | T1053.005 | Création de tâche planifiée (event 4698) |
| LocalUser | T1136.001 | Création de compte local (4720/4726) |
| EncodedPS | T1059.001 | PowerShell encodé |
| Certutil | T1140/T1218 | LOLBin certutil (local, sans réseau) |
| ProcTree | T1059 | Arbre de processus suspect |

```powershell
# Tous les tests (invite de confirmation)
powershell -ExecutionPolicy Bypass -File .\Invoke-DetectionTests.ps1

# Sans invite, sur un poste de test autorisé
.\Invoke-DetectionTests.ps1 -IUnderstand

# Une sélection de tests
.\Invoke-DetectionTests.ps1 -Tests EICAR,AMSI,FailedLogons -IUnderstand
```

Le script pré-remplit la feuille **« Journal des tests »** du classeur
(`-LogPath`, défaut : `Suivi_Tests_Detection.xlsx` à côté du script) : ID,
date/heure, technique, description, objectif, PC, exécutant, commande, détection
attendue. Sans le module **ImportExcel**, il écrit un `.csv` équivalent.

Chaque campagne reçoit un **identifiant unique** (marqueur dans les commandes)
pour retrouver facilement les événements côté SOC.

## `Suivi_Tests_Detection.xlsx`

- **Mode d'emploi** — instructions et sécurité.
- **Journal des tests** — une ligne par test. Colonnes **vertes** pré-remplies
  par le script ; colonnes **jaunes** à compléter par le SOC : alerte AV
  remontée ? date/heure, alerte SIEM remontée ? date/heure, délai de détection,
  sévérité, statut global. Listes déroulantes et ligne d'exemple fournies.
- **Synthèse (KPI)** — taux de détection, alertes AV/SIEM remontées, délai moyen,
  répartition par catégorie (formules automatiques).
- **Catalogue des tests** — **~40 tests** de validation (bien plus que ceux
  automatisés) couvrant reconnaissance, accès aux identifiants, persistance,
  élévation, évasion, exécution, mouvement latéral, exfiltration et impact.
  La colonne **« Automatisé (script) »** indique si le test est réalisé par le
  script (`Oui`), à réaliser manuellement (`Non — plan de test`) ou destructif à
  n'exécuter qu'en environnement isolé.

Les tests marqués **destructifs** (effacement de journal, suppression de clichés
VSS, simulation de ransomware, désactivation d'AV…) ne sont **pas** automatisés :
ils figurent au catalogue comme objectifs de validation, à réaliser uniquement
en environnement isolé avec un simulateur validé (ex. Atomic Red Team).

## Prérequis

- Windows + PowerShell 5.1+
- Optionnel : module **ImportExcel** pour écrire directement dans le `.xlsx`
  (`Install-Module ImportExcel -Scope CurrentUser`) — sinon journal `.csv`
- Droits **administrateur** recommandés (certains tests créent tâche/compte)

## Auteur

Valérian DUFOUR / Claude
