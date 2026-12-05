# Démonstration CoreGuard (laboratoire)

Ce dossier contient les spécimens de démonstration de CoreGuard.

## Principe

Les scénarios utilisent des **spécimens bénins de laboratoire** : des fichiers et scripts conçus uniquement pour déclencher les détecteurs de CoreGuard.

- **Aucune nuisance réelle** : un spécimen ne chiffre, ne vole et ne modifie rien en dehors de son périmètre de test.
- **Exécution isolée** : les scénarios tournent dans un dossier de test dédié, jamais sur des données utilisateur.
- **Kill switch** : chaque scénario peut être interrompu immédiatement, et le kill switch réseau de CoreGuard coupe les communications si besoin.

## Scénarios prévus

| # | Scénario | Cible de détection | Défense attendue |
|---|----------|--------------------|------------------|
| 1 | Ransomware simulé + suppression des copies VSS | Modification massive de fichiers, `vssadmin delete shadows` (ETW) | Canaris anti-ransomware, arrêt du processus, restauration |
| 2 | Désactivation de la protection | Tentative d'arrêt du service ou de l'antivirus | Anti-`taskkill`, réaction immédiate |
| 3 | Script PowerShell malveillant | Contenu du script analysé par AMSI avant exécution | Blocage du script par AMSI |
| 4 | Périphérique BadUSB | Comportement de frappe automatique d'un périphérique HID | Détection comportementale, alerte |
| 5 | Injection mémoire | Relation parent-enfant suspecte et écriture dans un processus tiers (ETW) | Détection comportementale, arrêt du processus |
| 6 | Phishing visuel | Page imitant une page de connexion connue, détectée par OCR | Alerte via l'extension navigateur (OCR) |
| 7 | Vol d'identifiants | Accès aux données de connexion stockées par le navigateur | Anti-infostealer navigateur, alerte |
| 8 | Crypto-clipper | Remplacement d'une adresse de portefeuille dans le presse-papiers | Presse-papiers intelligent, restauration de la valeur |
| 9 | Persistance | Ajout d'une entrée Run/RunOnce, tâche planifiée ou service | Gardien de persistance, signalement et retrait |
| 10 | Accès caméra | Ouverture de la caméra par un processus non autorisé | Privacy Guard, alerte et blocage |

> Les colonnes « Cible » et « Défense » sont à valider avec le document de référence du projet (« CoreGuard — Topo Complet »), qui n'est pas dans le dépôt.

---

## Spécimens fournis (tous « DÉMO — INOFFENSIF »)

Tous les chemins de test sont sous `%TEMP%\CoreGuardDemo`, `127.0.0.1`/`localhost` uniquement, données factices. Depuis `demo/`, avec PowerShell (`-ExecutionPolicy Bypass -File ...` si besoin). Le scénario 10 (caméra) n'a pas encore de spécimen. Le scénario 2 (désactivation de la protection) a le spécimen `08-anti-kill`, qui ne vise que CoreGuard.

| Dossier | Scénario | Lancer | Déclenche | Défense attendue | Nettoyage |
|---------|----------|--------|-----------|------------------|-----------|
| `01-powershell-amsi` | 3 | `.\01-powershell-amsi\demo-amsi.ps1` | Base64 + `FromBase64String` + `Invoke-Expression` (texte décodé : `DEMO-INOFFENSIF`), analysé par le fournisseur AMSI CoreGuard | Script **bloqué avant exécution** (« contenu malveillant… bloqué par votre logiciel antivirus ») ; alerte « Script bloqué » dans CoreGuard | Aucun |
| `02-ransomware-canari` | 1 | `.\02-ransomware-canari\demo-ransomware.ps1` (`-NbFichiers N`) | « Chiffre » ses propres fichiers dans `Documents\CoreGuardDemo`, puis écrit dans les **leurres CoreGuard** (liste blanche : noms exacts des canaris uniquement) ; `vssadmin delete shadows` seulement affiché via `echo`. Se relance dans un processus dédié | Service installé + audit : le spécimen est **arrêté** (code `0xC0DE0001`) et les leurres restaurés ; sans audit : leurres restaurés, pas d'arrêt | `-Nettoyer` ; kill switch : fichier `STOP` dans `Documents\CoreGuardDemo` |
| `03-persistance` | 9 | `.\03-persistance\demo-persistance.ps1` | Clé `HKCU\...\Run\CoreGuardDemo` + tâche `CoreGuardDemoTask` (ONLOGON) vers `inoffensif.cmd` (écrit une ligne dans un journal de test) | Gardien de persistance | **Obligatoire** : `.\03-persistance\demo-persistance.ps1 -Nettoyer` |
| `04-badusb-hid` | 4 | `dotnet run --project .\04-badusb-hid` (à lancer soi-même : la fenêtre doit avoir le focus) | Injection `SendInput` à plusieurs centaines de car/s dans SA propre fenêtre | Module « Clavier (BadUSB) » : alerte « Frappe automatique bloquée », frappes avalées 10 s | Fermer la fenêtre (Échap) |
| `05-crypto-clipper` | 8 | `.\05-crypto-clipper\ClipperSim.exe` (ou `dotnet run --project .\05-crypto-clipper`) | Copie une fausse adresse BTC « victime », puis tente chaque seconde de la remplacer par une fausse adresse « pirate » ; affiche le contenu réel du presse-papiers et une ligne `RESULTAT` | Avant (module *Presse-papiers* désactivé au tableau de bord) : « la victime collerait l'adresse du PIRATE ». Après : chaque remplacement « ANNULE », alerte « Adresse crypto remplacée par ClipperSim.exe » | `Ctrl+C` ou 30 s ; rien à nettoyer |
| `06-phishing-visuel` | 6 | `.\06-phishing-visuel\serve-phishing-demo.ps1` puis ouvrir `http://localhost:8080` | Faux « Sign in » Microsoft rendu en image (texte absent du HTML), sans formulaire | OCR anti-phishing (extension navigateur) | `Ctrl+C` ou `http://localhost:8080/stop` |
| `08-anti-kill` | 2 | `.\08-anti-kill\demo-anti-kill.ps1` (service installé) | `Stop-Service`, `sc stop` et `taskkill /F` sur le service et le watchdog CoreGuard | Arrêts refusés, relance mutuelle si un processus tombe ; seul le mot de passe arrête la protection | Aucun |
| `09-injection-memoire` | 5 | `dotnet run --project .\09-injection-memoire` | Faux en-tête d'exécutable (MZ/PE, aucun code) écrit dans une zone RWX de SA propre mémoire, jamais exécuté | Arrêt du processus au prochain scan mémoire (≤ 50 s) ; alerte « Code injecté » | Aucun |
| `07-vol-identifiants` | 7 | `.\07-vol-identifiants\demo-infostealer.ps1` (service installé) | Passe en revue les chemins de navigateurs, puis lit la clé et le faux « Login Data » du **profil leurre Chromium** déposé par CoreGuard (vérifie le marqueur avant toute lecture, ne touche jamais un vrai profil). Se relance dans un processus dédié | Arrêt du spécimen dès la lecture (audit NTFS) ; alerte « Vol d'identifiants bloqué » | `-Nettoyer` |
| `10-phishing-ia` | 6 | `dotnet run --project .\10-phishing-ia\eval` (mesure) ou `.\10-phishing-ia\serve-phishing-lab.ps1` (navigateur) | Pages de labo imitant PayPal, ameli, Orange Money, MTN MoMo, impots.gouv.fr, Netflix + arnaques sans marque + sites légitimes | Base de confiance, OCR, IA locale, liste noire, interception | `Ctrl+C` ou `http://localhost:8088/stop` |
| `11-telechargement` | 19 | `.\11-telechargement\demo-telechargement.ps1` | 4 fichiers de test avec marque du Web (exe non signé, script, PDF, site restreint) | Smart Download Guard vert / orange / rouge | `-Nettoyer` |
| `12-paranoia` | 17 | `.\12-paranoia\demo-paranoia.ps1` (Mode Paranoïa activé) | Programme non signé qui attend 60 s, lancé depuis Téléchargements | Blocage d'exécution du Mode Paranoïa | `-Nettoyer` |
| `13-pare-feu-wfp` | 6 | `dotnet run --project .\13-pare-feu-wfp` (console administrateur) | curl.exe bloqué par un filtre WFP puis débloqué | Pare-feu natif WFP | session dynamique : rien à nettoyer |

Les projets C# (`BadUsbSim.csproj`, `ClipperSim.csproj`) sont isolés et ne sont pas dans `AntivirusIA.slnx`.
