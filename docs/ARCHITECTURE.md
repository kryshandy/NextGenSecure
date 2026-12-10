# Architecture de CoreGuard : qui fait quoi, où est le code, où sont les données

Ce document sert de carte. Pour chaque fonctionnalité, il dit **où est le code**, **comment il décide** (avec les
vrais chiffres du code) et **où il range ses données**. Chaque notion technique est d'abord expliquée en français
simple dans un encadré « En clair ».

**Sommaire**
1. Les 4 morceaux qui tournent sur le PC
2. Les projets de la solution
3. Où est stocké quoi sur le PC installé
4. Le trajet d'une détection, de bout en bout
5. Les moteurs d'analyse de fichiers et le calcul du score
6. La base virale : signatures et règles
7. L'intelligence artificielle : niveau 1 (EMBER) et niveau 2 (LLM local)
8. La protection en temps réel, module par module
9. Le navigateur : la cascade anti-phishing
10. Auto-défense : ce qui protège CoreGuard lui-même
11. « Je cherche… » : index rapide
12. Lexique en français facile

## 1. Les 4 morceaux qui tournent sur le PC

```
                 ┌──────────────────────────── Session de l'utilisateur ────────────────────────────┐
                 │                                                                                    │
 Navigateur ──── │ Extension (JS) ──Native Messaging──► CoreGuard.Extension.exe (hôte : OCR, QR, URL) │
 (Edge/Chrome)   │                                              │ pipe utilisateur                    │
                 │                                              ▼                                     │
                 │  AntivirusIA.UI.exe (application WPF + icône) ◄── pipe « CoreGuard.Service.v1 » ──┐ │
                 │   modules de session : presse-papiers, BadUSB, persistance, téléchargements,      │ │
                 │   caméra/micro, coffre, analyse de fichiers, IA locale (LLM), écran de verrouillage│ │
 PowerShell,  ── │ ► CoreGuard.AmsiProvider.dll (chargée DANS chaque programme de script) ─── pipe ──┤ │
 wscript, Office │                                                                                   │ │
                 └───────────────────────────────────────────────────────────────────────────────────│─┘
                 ┌──────────────────────────── Session 0 (SYSTEM) ───────────────────────────────────▼─┐
                 │  CoreGuard.Service.exe (service « CoreGuardService ») + son watchdog (même .exe)      │
                 │   ETW, leurres + audit NTFS, anti-voleur d'identifiants, analyse AMSI, scan mémoire,  │
                 │   verrouillage d'urgence, Mode Paranoïa (USB + WFP), contrôle à distance (HTTP 8742), │
                 │   auto-défense (DACL, watchdog, mot de passe, configuration verrouillée)             │
                 └───────────────────────────────────────────────────────────────────────────────────────┘
```

**Pourquoi deux processus principaux ?** Le service (SYSTEM) a les droits pour arrêter n'importe quel processus et lire
le journal de sécurité, et il démarre avant toute session. Mais le presse-papiers, le clavier et les fenêtres
n'existent que dans la session de l'utilisateur : ces modules vivent donc dans l'application. Les deux se parlent par
un **named pipe** dont les droits refusent le réseau ; l'application refuse tout serveur qui n'est pas en session 0
(un malware ne peut pas se faire passer pour le service).

> **En clair.** Imagine un immeuble. Le **service** est le gardien au sous-sol : il a toutes les clés, il est là avant
> que les habitants arrivent, et il peut expulser n'importe qui. L'**application** est le concierge dans le hall : elle
> voit ce que l'habitant fait (ce qu'il copie, ce qu'il tape, ses fenêtres) et lui parle. Les deux communiquent par un
> **tuyau privé** (le *named pipe*) qui n'existe qu'à l'intérieur de l'immeuble : personne depuis la rue (le réseau) ne
> peut y brancher un téléphone.

## 2. Les projets de la solution (`AntivirusIA.slnx`)

Règle : chaque module ne dépend que de `AntivirusIA.Core` (contrats). L'assemblage se fait dans deux « racines de
composition » : `AntivirusIA.UI/App.xaml.cs` (application) et `CoreGuard.Service/Program.cs` (service).

### Socle et analyse de fichiers

| Projet | Fichiers clés | Rôle |
|---|---|---|
| `AntivirusIA.Core` | `Interfaces/IDetectionEngine.cs`, `IKernelActionProvider.cs`, `IQuarantineService.cs`, `Services/ScanPipeline.cs`, `ScoringService.cs` | Contrats, modèles, pipeline d'analyse : chaque moteur ajoute des points, `ScoringService` donne le verdict (≥ 30 suspect, ≥ 70 malveillant) |
| `AntivirusIA.Engines` | `SignatureEngine.cs`, `PatternRuleEngine.cs`, `PeStaticEngine.cs`, `EntropyAnalyzer.cs`, `HeuristicEngine.cs`, `AuthenticodeVerifier.cs`, `Data/signatures.json`, `Data/rules.json` | Moteurs statiques : empreintes SHA-256, règles de contenu (9), structure PE, entropie, signature numérique |
| `AntivirusIA.Ml` | `EmberFeatures.cs` (616 caractéristiques), `EmberOnnxEngine.cs`, `Models/ember-subset.onnx` | IA niveau 1 : modèle LightGBM exporté en ONNX |
| `AntivirusIA.AI` | `LLamaSharpProvider.cs`, `AiPromptBuilder.cs`, `AiResponseParser.cs` | IA niveau 2 : LLM local Llama 3.2 3B (explications, avis phishing) |
| `AntivirusIA.Infrastructure` | `QuarantineService.cs`, `SqliteScanRepository.cs` | Quarantaine chiffrée AES-256-GCM, historique SQLite |
| `CoreGuard.Response` | `UserModeActionProvider.cs`, `Native.cs` | Actions : arrêter / suspendre un processus, bloquer le réseau, ACL de fichier, durcir son propre processus |

### Protection en temps réel

| Projet | Fichiers clés | Rôle | Tourne dans |
|---|---|---|---|
| `CoreGuard.Service` | `ProtectionWorker.cs` (chef d'orchestre), `Program.cs` (CLI `--set-password`, `--stop`…), `ServiceHost.cs`, `Watchdog.cs`, `ServiceConfigLock.cs` | Démarre chaque module, répond aux commandes du pipe, auto-défense | Service |
| ↳ anti-ransomware | `CanaryGuard.cs`, `UserProfiles.cs` + `CoreGuard.RealTime/CanaryManager.cs`, `CanaryAudit.cs` | Leurres cachés, audit NTFS (événement 4663 = PID exact), arrêt + restauration | Service |
| ↳ anti-voleur d'identifiants | `CredentialGuard.cs`, `CredentialTargets.cs`, `CredentialAccessPolicy.cs`, `SignerCache.cs` | Audit en lecture des fichiers des navigateurs, seul le navigateur signé est autorisé | Service |
| ↳ AMSI | `ScriptScanner.cs` + `CoreGuard.AmsiProvider/ComServer.cs`, `ScanClient.cs` | La DLL reçoit chaque script, le service le juge (règles + Base64 décodé) | DLL dans le programme de script → service |
| ↳ mémoire | `MemoryGuard.cs` + `CoreGuard.Memory/ProcessMemoryScanner.cs`, `MemoryRegionClassifier.cs` | Toutes les 30 s : exécutable caché en mémoire privée → arrêt | Service |
| ↳ verrouillage | `Lockdown.cs`, `RemoteLock.cs` + `AntivirusIA.UI/Services/LockdownController.cs`, `Views/LockScreenWindow` | USB, périphériques, réseau ; écran CoreGuard ; Ctrl+R + mot de passe | Service + application |
| ↳ Mode Paranoïa | `ParanoiaGuard.cs` + `CoreGuard.Behavior/UserDirExecutionGuard.cs`, `CoreGuard.Network/WfpFirewall.cs` | USBSTOR coupé, pare-feu WFP, programmes non signés des dossiers utilisateur arrêtés | Service |
| ↳ téléphone | `RemoteControl.cs`, `RemotePage.cs` | Serveur HTTP local 8742, QR d'association, ordres signés HMAC | Service |
| `CoreGuard.Behavior` | `EtwProcessMonitor.cs`, `BehaviorRuleEngine.cs`, `PersistenceWatcher.cs`, `PersistenceRisk.cs`, `ScheduledTasks.cs` | Comportement des processus (ETW) ; persistance (Run, tâches, Démarrage, services) | Service (ETW) / application (persistance) |
| `CoreGuard.RealTime` | `RealtimeFileMonitor.cs`, `MarkOfTheWeb.cs` | Surveillance des dossiers, origine des téléchargements (`Zone.Identifier`) | Application |
| `CoreGuard.Devices` | `KeystrokeCadenceAnalyzer.cs`, `KeyboardInjectionGuard.cs`, `BadUsbMonitor.cs`, `InputLockHook.cs` | BadUSB par cadence de frappe ; blocage clavier du verrouillage | Application |
| `CoreGuard.Privacy` | `ClipboardGuardian.cs`, `ClipboardAnalysis.cs`, `SensorMonitor.cs`, `SensorControl.cs` | Anti-clipper, effacement des secrets copiés, caméra / micro | Application |
| `CoreGuard.Network` | `WfpFirewall.cs`, `WindowsFirewall.cs`, `PortInspector.cs` | Pare-feu natif WFP et pare-feu Windows | Service |
| `CoreGuard.Ipc` | `IpcContract.cs` (types de messages), `PipeServer.cs` (liste des commandes acceptées), `ServiceClient.cs`, `StopAuthentication.cs` (mot de passe : PBKDF2 + défi HMAC), `SiteReview.cs`, `VaultBroker.cs` | Tous les échanges entre processus | Partagé |

### Navigateur, coffre, interface, installation

| Projet | Fichiers clés | Rôle |
|---|---|---|
| `CoreGuard.Extension` | `extension/manifest.json`, `background.js`, `content.js`, `blocked.html`, `popup.html` | Extension MV3 : vérifie chaque page, page d'interception, fenêtre « doute », remplissage |
| ↳ hôte natif | `Program.cs`, `HostRouter.cs`, `SiteAnalyzer.cs`, `TrustBase.cs`, `PublicSuffixList.cs`, `OcrPhishingAnalyzer.cs`, `QrCodeScanner.cs`, `Data/top-domains.txt`, `Data/phishing-blocklist.txt` | Cascade anti-phishing : confiance → liste noire → 100 000 sites connus → règles d'URL → OCR / QR → IA |
| `CoreGuard.Vault` | `Vault.cs` | Coffre : Argon2id + AES-256-GCM + SQLite |
| `AntivirusIA.UI` | `App.xaml.cs` (assemblage), `Services/ProtectionService.cs` (modules de session), `ServiceLink.cs` (lien au service), `BackgroundHost.cs` (icône, Quitter protégé), `PhishingReviewService.cs`, `PersistencePromptService.cs`, `ScanService.cs`, `VaultService.cs` ; `ViewModels/*`, `Views/*`, `Themes/*` | Interface WPF (MVVM) et hôte des modules de session |
| `CoreGuard.Setup` | `Installer.cs`, `MainWindow.xaml(.cs)` | Assistant d'installation et de désinstallation hors ligne |

### Autour du code

| Dossier | Contenu |
|---|---|
| `*.Tests` (13 projets) | Tests MSTest (472) |
| `demo/01…13` | Spécimens inoffensifs de démonstration, chacun avec son README |
| `scripts/` | `build-setup.ps1` (installateur + zip complet), `install-service.ps1` / `uninstall-service.ps1` (développement), `build-amsi-provider.ps1`, `install-browser-extension.ps1`, `download-model.ps1`, `ml/train_ember_subset.py` (entraînement EMBER) |
| `models/` | Modèle LLM GGUF (2 Go, non versionné dans git) |
| `docs/` | `GUIDE.md`, `TESTING.md`, `IA-ENTRAINEMENT.md`, `AUDIT.md`, `MODULES.md`, ce fichier |
| `.github/workflows/release.yml` | Release GitHub automatique (tag `v*`) |
| `artifacts/` | Installateur construit et zip complet (non versionnés) |

## 3. Où est stocké quoi sur le PC installé

| Emplacement | Contenu | Qui l'écrit |
|---|---|---|
| `C:\Program Files\CoreGuard\App` | Application, `Models\` (GGUF 2 Go, EMBER ONNX), `Data\rules.json`, runtime C++ | Installateur |
| `C:\Program Files\CoreGuard\Service` | Service + watchdog | Installateur |
| `C:\Program Files\CoreGuard\Amsi`, `BrowserHost`, `Extension`, `Docs`, `Demo`, `Setup` | Fournisseur AMSI, hôte et extension, guides, spécimens, désinstalleur | Installateur |
| `C:\ProgramData\CoreGuard\protection.json` | **Empreinte** du mot de passe de protection (PBKDF2, jamais le mot de passe) | `--set-password` |
| `C:\ProgramData\CoreGuard\paranoia.json`, `lockdown.json` | État du Mode Paranoïa et du verrouillage (réappliqués au redémarrage) | Service |
| `C:\ProgramData\CoreGuard\remote-control.json`, `remote-lock.json` | Téléphone associé (clé), ordre à distance par dossier | Service |
| `C:\ProgramData\CoreGuard\watchdog.log` | Journal du watchdog | Watchdog |
| `%LocalAppData%\CoreGuard\settings.json` | Réglages de l'application (modules, seuils, thème) | Application |
| `%LocalAppData%\CoreGuard\coreguard.db` | Historique des analyses (SQLite) | Application |
| `%LocalAppData%\CoreGuard\quarantine\` | Fichiers en quarantaine `.quar` (AES-256-GCM, clé DPAPI) + `index.json` | Application |
| `%LocalAppData%\CoreGuard\vault.cgdb` | Coffre-fort chiffré | Application |
| `%LocalAppData%\CoreGuard\phishing\` | Sites de confiance, liste noire personnelle, mise à jour OpenPhish | Application et hôte de l'extension |
| `%LocalAppData%\CoreGuard\signatures\` | Listes d'empreintes ajoutées par l'utilisateur (`.txt`, `.sha256`, `.json`) | Utilisateur |
| Registre `HKLM\SOFTWARE\Microsoft\AMSI\Providers\{6B3C2F1E-…}` | Enregistrement du fournisseur AMSI | Installateur |
| Registre `…\NativeMessagingHosts\com.coreguard.host` (HKLM + HKCU) | Déclaration de l'hôte aux navigateurs | Installateur |
| Registre `HKCU\…\Run\CoreGuard` | Démarrage caché de l'application à l'ouverture de session | Application |
| Profils utilisateurs (Documents, Bureau, Images) | Leurres cachés anti-ransomware | Service |

## 4. Le trajet d'une détection, de bout en bout

1. **Script PowerShell** : PowerShell → `amsi.dll` → `CoreGuard.AmsiProvider.dll` → pipe → `ProtectionWorker.HandleCommand`
   (`AmsiScan`) → `ScriptScanner.Evaluate` → verdict « bloquer » → PowerShell affiche « contenu malveillant ». L'alerte
   remonte à l'application par le même pipe (`AlertHub`).
2. **Ransomware** : un processus modifie un leurre → l'audit NTFS écrit l'événement 4663 avec son PID → `CanaryGuard`
   → `UserModeActionProvider.TerminateProcessAsync` → leurre restauré → alerte.
3. **Page de phishing** : `content.js` → `background.js` → hôte natif (`HostRouter`) → `SiteAnalyzer` (cascade) → si
   zone grise : pipe utilisateur → `PhishingReviewService` (LLM) → verdict → `blocked.html`.

## 5. Les moteurs d'analyse de fichiers et le calcul du score

> **En clair.** Analyser un fichier, c'est comme un contrôle à l'aéroport avec plusieurs agents. Chacun regarde une
> chose différente (le passeport, le bagage, le comportement) et note ce qui l'inquiète avec des **points**. À la fin, on
> additionne : moins de 30 points, on laisse passer ; de 30 à 69, on surveille ; 70 et plus, on arrête.

**Où :** `AntivirusIA.Core/Services/ScanPipeline.cs` fait passer le fichier devant chaque moteur, dans l'ordre où ils
sont enregistrés dans `AntivirusIA.UI/App.xaml.cs` (signatures, règles, heuristiques, entropie, structure PE, EMBER). Chaque moteur implémente `IDetectionEngine` et renvoie des
**indices** (`Indicator` : moteur, explication, points, définitif ou non).

| Moteur (fichier) | Ce qu'il regarde | Points donnés (valeurs du code) |
|---|---|---|
| Signatures (`AntivirusIA.Engines/SignatureEngine.cs`) | Empreinte SHA-256 du fichier comparée à la base | **100, définitif** si l'empreinte est connue |
| Règles de contenu (`PatternRuleEngine.cs` + `Data/rules.json`) | Suites d'octets caractéristiques (voir §6) | 35 à 100 selon la règle ; EICAR et Mimikatz sont **définitifs** |
| Structure PE (`PeStaticEngine.cs`) | L'intérieur d'un `.exe`/`.dll` : sections, imports | section inscriptible **et** exécutable (RWX) +15 ; section exécutable à entropie ≥ 7,2 +20 ; section gonflée en mémoire (packer) +10 ; aucun import +15 ; imports sensibles (ex. `CreateRemoteThread` 12, `WriteProcessMemory` 10, `VirtualAllocEx` 8, `SetWindowsHookEx` 8…) plafonnés à +35 ; PE invalide/tronqué +30 ; table d'imports corrompue +10 |
| Entropie (`EntropyAnalyzer.cs`) | Le « désordre » des octets d'un exécutable qui n'est pas un PE | entropie ≥ 7,5 / 8 → +15 |
| Heuristiques (`HeuristicEngine.cs`) | Le nom et l'emplacement | caractère d'inversion RLO dans le nom +30 ; double extension (`facture.pdf.exe`) +25 ; programme dans Temp/AppData/ProgramData/Public +10 ; programme caché +10 |
| IA niveau 1 (`AntivirusIA.Ml/EmberOnnxEngine.cs`) | 616 mesures statistiques passées au modèle (§7) | +40 au seuil haut, +20 au seuil bas |

**Le calcul final** (`AntivirusIA.Core/Models/ScanResult.cs`, propriété `Score`) :
1. on additionne les indices **définitifs** (preuves : empreinte connue, règle caractéristique) ;
2. on additionne les indices **heuristiques** (soupçons) ; si le fichier porte une **signature numérique valide**
   (`AuthenticodeVerifier.cs`), ce total est **divisé par 4** (un installeur signé de Microsoft ou d'un éditeur connu
   est souvent compressé : ce n'est pas suspect en soi) ;
3. score = définitifs + heuristiques, borné entre 0 et 100 ;
4. verdict (`ScoringService.cs`) : **≥ 70 Malveillant**, **≥ 30 Suspect**, sinon **Sain**. Les deux seuils sont
   réglables dans *Réglages* (`ThresholdSuspect`, `ThresholdMalicious` de `settings.json`).

**Échec sécurisé :** si un moteur plante sur un fichier (fichier piégé pour faire échouer l'analyse ?), le pipeline
ajoute **+15 points** (`EngineFailurePoints`) et marque le résultat « incomplet » au lieu de répondre « Sain ».

**Ensuite :** `AntivirusIA.UI/Services/ScanService.cs` demande à l'IA locale (§7) d'**expliquer** le verdict en français ;
si l'utilisateur clique *Quarantaine*, `AntivirusIA.Infrastructure/QuarantineService.cs` chiffre le fichier
(AES-256-GCM, clé protégée par Windows DPAPI) et l'historique est écrit par `SqliteScanRepository.cs`.

## 6. La base virale : signatures et règles

> **En clair.** Une **signature** (empreinte SHA-256) est comme l'empreinte digitale d'un fichier : si on connaît
> l'empreinte d'un criminel, on le reconnaît à coup sûr, mais il suffit qu'il change un seul octet pour avoir une autre
> empreinte. Une **règle** est plutôt un **signalement** (« porte un tatouage précis ») : elle reconnaît toute une
> famille, même modifiée.

**Il n'y a pas de grosse base virale téléchargée depuis un nuage**, et c'est un choix : CoreGuard est 100 % local.

| Base | Fichier | Contenu aujourd'hui |
|---|---|---|
| Empreintes intégrées | `AntivirusIA.Engines/Data/signatures.json` | **1** empreinte : le fichier de test EICAR |
| Empreintes ajoutées par l'utilisateur | `%LocalAppData%\CoreGuard\signatures\` | tout fichier `.json`, `.txt` ou `.sha256` déposé (une empreinte par ligne) ; chargé au démarrage |
| Règles de contenu | `AntivirusIA.Engines/Data/rules.json` (copié dans `App\Data\rules.json`) | **9** règles, ci-dessous |

| Règle | Repère | Points | Condition |
|---|---|---|---|
| `EICAR-Test-File` | texte standard EICAR | 100, définitif | les 2 motifs |
| `HackTool-Mimikatz` | `sekurlsa::`, `lsadump::`, `gentilkiwi` (texte et UTF-16) | 100, définitif | 2 motifs sur 6 |
| `Script-AmsiBypass` | `amsiInitFailed`, « AmsiScanBuffer patch » | 70 | un seul suffit |
| `Script-Base64Execution` | `FromBase64String(` **et** `Invoke-Expression` | 60 | les 2 |
| `Ransom-ShadowCopyDelete` | `vssadmin`, `delete shadows`, `shadowcopy delete`, `wbadmin delete catalog`, `recoveryenabled no` | 60 | 2 motifs |
| `Ransom-Note` | « your files have been encrypted », « bitcoin », « decrypt », `.onion`, « vos fichiers ont »… | 45 | 3 motifs |
| `Script-DownloadCradle` | `DownloadString(`, `Net.WebClient`, `-EncodedCommand`, `IEX(`… | 40 | 3 motifs |
| `Stealer-BrowserCredentials` | `\Login Data`, `encrypted_key`, `\Local State`, `CryptUnprotectData`, `logins.json` | 40 | 3 motifs |
| `Loader-ReflectiveDll` | `ReflectiveLoader` | 35 | un seul suffit |

Ces mêmes règles servent **deux fois** : pour analyser un fichier sur disque (§5) et pour juger chaque script reçu par
AMSI (§8).

**Pourquoi si peu d'empreintes ?** Les empreintes ne reconnaissent que des fichiers **déjà vus** ailleurs ; elles
demandent une mise à jour permanente depuis un serveur. CoreGuard mise plutôt sur ce qui reconnaît **l'inconnu** : les
règles de famille, la structure PE, l'IA statique et surtout le **comportement** au moment de l'attaque (leurres,
audit, ETW, mémoire). Limite assumée : un malware connu mais discret, qui ne déclenche aucune de ces couches, ne serait
pas reconnu par son nom.

## 7. L'intelligence artificielle : niveau 1 (EMBER) et niveau 2 (LLM local)

CoreGuard contient **deux IA différentes**, qui ne font pas le même travail.

### IA niveau 1 : le classifieur statique EMBER (rapide, chiffré, mesuré)

> **En clair.** On a montré à un programme des centaines de milliers de fichiers déjà classés « sain » ou
> « malveillant », décrits par des mesures (quels octets reviennent souvent, où le fichier est désordonné, quels
> textes il contient). Il en a tiré des milliers de petites règles « si… alors… ». Face à un nouveau fichier, il donne
> une **probabilité** d'être malveillant, en quelques millisecondes, sans réseau.

| Étape | Où | Détail |
|---|---|---|
| Données | jeu public EMBER 2018 | mesures de 1 million de fichiers Windows (aucun binaire malveillant : seulement des nombres) |
| Entraînement | `scripts/ml/train_ember_subset.py` (Python, hors application) | LightGBM, 500 arbres de 64 feuilles, 199 541 fichiers ; seuils choisis pour 1 % et 0,1 % de fausses alertes |
| Modèle livré | `AntivirusIA.Ml/Models/ember-subset.onnx` | format ONNX, lu en C# par ONNX Runtime |
| Calcul des mesures | `AntivirusIA.Ml/EmberFeatures.cs` | 616 nombres : histogramme des octets, histogramme d'entropie, statistiques des chaînes ; identiques à la référence Python (test de parité) |
| Utilisation | `EmberOnnxEngine.cs` | fichier → 616 nombres → probabilité → +40 / +20 points |
| Résultats mesurés | test EMBER (100 561 fichiers jamais vus) | **AUC 0,980** ; seuil bas : 84,1 % détectés, 1,92 % de fausses alertes ; seuil haut : 62,7 % / 0,23 % ; **0 alerte au seuil haut sur les 2 177 fichiers de System32** ; ≈ 17 ms par fichier |

Le modèle **n'apprend pas sur ton PC** : il est figé. Le ré-entraîner = relancer le script Python puis remplacer le
`.onnx`. Méthode complète, vocabulaire et limites : [IA-ENTRAINEMENT.md](IA-ENTRAINEMENT.md).

### IA niveau 2 : le modèle de langage local Llama 3.2 3B (explique et tranche les cas gris)

> **En clair.** C'est un « ChatGPT » miniature qui tourne entièrement sur ton processeur, sans Internet. Il ne voit
> pas les octets d'un fichier : il lit un **résumé** (indices trouvés, texte d'une page, commande de démarrage) et
> répond en français. Il n'a **pas été entraîné par nous** : c'est le modèle public de Meta, guidé par des consignes
> écrites (le *prompt*).

| Élément | Où | Valeurs |
|---|---|---|
| Moteur | `AntivirusIA.AI/LLamaSharpProvider.cs` (bibliothèque LLamaSharp, format GGUF) | contexte 4 096 jetons, réponse ≤ 512 jetons, température 0,2 (réponses stables, peu d'imagination) — `AiOptions.cs` |
| Modèle | `C:\Program Files\CoreGuard\App\Models\Llama-3.2-3B-Instruct-Q4_K_M.gguf` (2 Go, quantifié 4 bits) | désactivable : *Réglages* > IA (`UseAi`) |
| Consignes et lecture des réponses | `AiPromptBuilder.cs`, `AiResponseParser.cs` | réponse structurée analysée ; une réponse illisible est ignorée |

Ses trois utilisations :
1. **Expliquer un verdict d'analyse** (`ScanService.cs`) : il reformule les indices. Il **ne change pas** le score.
2. **Juger une page web en zone grise** (`PhishingReviewService.cs`) : quand la cascade (§9) ne sait pas trancher. Délai
   maximal 40 s ; il peut seulement **aggraver** le verdict, jamais blanchir un site déjà jugé dangereux.
3. **Expliquer une nouvelle entrée de démarrage** (`PersistencePromptService.cs`) dans la fenêtre « Autoriser /
   Bloquer » ; sans IA, `PersistenceRisk.cs` fournit un résumé de repli.

**Pourquoi deux niveaux ?** Le niveau 1 est rapide et mesurable mais muet ; le niveau 2 comprend le contexte et parle,
mais il est lent (secondes) et moins prévisible. On utilise donc le niveau 1 partout et le niveau 2 seulement là où le
contexte compte, toujours encadré par des règles qui gardent le dernier mot.

## 8. La protection en temps réel, module par module

> **En clair.** L'analyse de fichiers juge un fichier **avant** qu'il agisse. La protection en temps réel regarde ce
> que les programmes **font** pendant qu'ils tournent, et les arrête sur le fait. C'est ce qui attrape les attaques
> nouvelles, que personne n'a encore jamais vues.

| Module | Code | Comment il décide | Réaction |
|---|---|---|---|
| **AMSI** (scripts) | `CoreGuard.AmsiProvider/` (DLL chargée dans PowerShell, wscript, Office) → pipe → `CoreGuard.Service/ScriptScanner.cs` | Le script tel qu'il va s'exécuter passe dans les règles de §6 ; les blocs Base64 sont décodés (jusqu'à 16) et analysés aussi. Bloqué si une règle définitive correspond ou si **score ≥ 60** | Windows refuse d'exécuter le script. Si le service ne répond pas, la DLL laisse passer (*fail-open*) pour ne pas casser PowerShell |
| **Anti-ransomware** | `CoreGuard.Service/CanaryGuard.cs`, `CoreGuard.RealTime/CanaryManager.cs`, `CanaryAudit.cs` | Des fichiers **leurres** cachés sont posés dans Documents, Bureau, Images. Windows journalise tout accès (audit NTFS, événement **4663**, qui donne le PID exact) | Le processus fautif est tué, le leurre restauré. Le démo 02b est arrêté **au premier leurre** |
| **Anti-voleur d'identifiants** | `CredentialGuard.cs`, `CredentialTargets.cs`, `CredentialAccessPolicy.cs`, `SignerCache.cs` | Audit en lecture sur `Login Data`, `Local State`, `logins.json`… Lecture autorisée seulement au **navigateur propriétaire signé** ou à un lecteur système (Windows, Defender) | Tout autre lecteur est tué. Un profil Chromium **leurre** sert d'appât |
| **Comportement (ETW)** | `CoreGuard.Behavior/EtwProcessMonitor.cs`, `BehaviorRuleEngine.cs` | Chaque création de processus est lue en direct. Règles : Office (Word, Excel, Outlook…) qui lance un shell (PowerShell, cmd, mshta…) = gravité 70, **90** si la commande est encodée ; commande de persistance = 60 ; suppression des clichés instantanés (préparation de ransomware) | Alerte (critique à partir de 80) ; la suppression des clichés instantanés est **arrêtée** (processus tué), les autres règles alertent sans tuer |
| **Persistance** | `PersistenceWatcher.cs`, `PersistenceRisk.cs`, `ScheduledTasks.cs` + `AntivirusIA.UI/Services/PersistencePromptService.cs` | Surveille les clés Run, les tâches planifiées, le dossier Démarrage, les services. Note de risque : dossier inscriptible par l'utilisateur, hôte de script, *LOLBin* (`mshta`, `rundll32`, `certutil`…) | Fenêtre « Autoriser / Bloquer » ; *Bloquer* supprime l'entrée |
| **Injection mémoire** | `CoreGuard.Service/MemoryGuard.cs`, `CoreGuard.Memory/ProcessMemoryScanner.cs`, `MemoryRegionClassifier.cs` | Toutes les **30 s** (premier passage après 20 s) : cherche un vrai exécutable (`MZ` + `PE`) caché dans la mémoire **privée et exécutable** d'un processus, là où aucun fichier n'a été chargé | Processus arrêté, alerte « Code injecté » |
| **BadUSB** | `CoreGuard.Devices/KeystrokeCadenceAnalyzer.cs`, `BadUsbMonitor.cs`, `KeyboardInjectionGuard.cs` | Mesure le rythme des **30 dernières touches** : plus de **200 touches/s** = impossible pour un humain ; plus de **40/s** avec un rythme trop régulier (variation < 30 %) = machine ; seuil abaissé à 25/s juste après le branchement d'un nouveau clavier | Clavier bloqué 10 s, alerte (verrouillage complet en option) |
| **Presse-papiers** | `CoreGuard.Privacy/ClipboardGuardian.cs`, `ClipboardAnalysis.cs` | Écoute chaque changement du presse-papiers (décision pure dans `ClipboardAnalysis.Judge`). Une adresse crypto remplacée par une autre par un programme **qui n'est pas au premier plan** est annulée **quel que soit le délai** ; toute autre modification en arrière-plan moins de 200 ms après la copie aussi. Efface les secrets copiés (clé API, carte, clé privée) après 30 s | Valeur d'origine restaurée, processus fautif nommé dans l'alerte « Presse-papiers » (une alerte toutes les 5 s au plus). Avant le correctif du 05/12/2026, un clipper qui attendait plus de 200 ms passait ; démo 05 vérifiée après correctif |
| **Caméra / micro** | `SensorMonitor.cs`, `SensorControl.cs` | Lit dans le registre de confidentialité de Windows quels programmes utilisent la caméra ou le micro en ce moment | Alerte ; bouton *Couper* : arrête le programme et retire l'autorisation aux applications de bureau |
| **Téléchargements** | `CoreGuard.RealTime/RealtimeFileMonitor.cs`, `MarkOfTheWeb.cs` | Chaque nouveau fichier dans Téléchargements est analysé (§5) ; le site d'origine est lu dans `Zone.Identifier` | Fenêtre verte / orange / rouge avec le site d'origine |
| **Mode Paranoïa** | `ParanoiaGuard.cs`, `CoreGuard.Behavior/UserDirExecutionGuard.cs`, `CoreGuard.Network/WfpFirewall.cs` | Coupe le stockage USB (`USBSTOR` = 4), active des filtres du pare-feu natif WFP, arrête les programmes **non signés** lancés depuis les dossiers de l'utilisateur (chaque démarrage vu par ETW est examiné, même si Windows réutilise un ancien PID : corrigé le 05/12/2026) | Activation libre ; désactivation par mot de passe |
| **Verrouillage d'urgence** | `Lockdown.cs`, `RemoteLock.cs`, `AntivirusIA.UI/Services/LockdownController.cs` | Déclenché à la main, par le téléphone ou par un BadUSB | Écran CoreGuard, USB et nouveaux périphériques refusés ; Ctrl+R + mot de passe pour sortir |
| **Contrôle par téléphone** | `RemoteControl.cs`, `RemotePage.cs` | Serveur HTTP local (port 8742), téléphone associé par QR code, chaque ordre signé (HMAC) | Verrouiller, déverrouiller, Paranoïa ; 5 ordres refusés = blocage |

> **En clair, les mots de ce tableau.** **ETW** : le « journal de bord » interne de Windows, que le service lit en
> direct pour voir naître chaque programme. **Audit NTFS** : Windows note qui a touché à un fichier précis, avec le
> numéro du programme (PID) : on sait exactement qui tuer. **Leurre** (*canari*) : un faux fichier que personne n'a
> de raison d'ouvrir ; s'il est modifié, c'est forcément un ransomware. **LOLBin** : un vrai programme de Windows
> détourné par les attaquants (« living off the land »). **WFP** : le moteur du pare-feu intégré à Windows.

## 9. Le navigateur : la cascade anti-phishing

> **En clair.** Pour chaque page, CoreGuard pose des questions de la plus rapide à la plus lente, et s'arrête dès qu'il
> a une réponse sûre. La plupart des sites (Google, ta banque…) sont reconnus en une fraction de milliseconde ; seuls
> les sites inconnus qui demandent un mot de passe ou affichent une marque vont jusqu'à l'IA.

Chemin : `CoreGuard.Extension/extension/content.js` (dans la page) → `background.js` → Native Messaging →
`CoreGuard.Extension.exe` (`HostRouter.cs`) → `SiteAnalyzer.cs`.

1. **Site de confiance déclaré par toi** → sûr. Seul l'utilisateur peut « remonter » un site, et l'application lui
   redemande confirmation dans sa propre fenêtre (une page web ne peut pas cliquer à ta place).
2. **Liste noire** (OpenPhish, mis à jour toutes les 12 h si activé, + ta liste personnelle) → phishing immédiat.
3. **Domaine connu** : parmi les 100 000 domaines les plus visités (`Data/top-domains.txt`, classement Tranco), en
   isolant le vrai domaine grâce à la *Public Suffix List* (`PublicSuffixList.cs`) → sûr, sans capture. Les hébergeurs
   où n'importe qui publie (pages gratuites) sont exclus de cette confiance.
4. **Règles d'adresse** (`PhishingLogic`) : homographes (`paypa1`), fautes volontaires (typosquatting), marque dans un
   sous-domaine, adresse IP, `http` sans chiffrement.
5. **Formulaire de connexion** → capture de la page, **OCR** (`OcrPhishingAnalyzer.cs`, lecture du texte affiché) et
   **QR codes** (`QrCodeScanner.cs`) : si la page affiche « PayPal » sur un domaine qui n'est pas celui de PayPal →
   phishing.
6. **Zone grise** → l'IA locale (§7) lit un extrait de la page (1 200 caractères au plus) et peut **aggraver** le
   verdict.

Résultat : page d'interception `blocked.html`, ou fenêtre « CoreGuard doute de ce site » (**Ctrl+Maj+Y** pour la
forcer). Le **coffre-fort** (`CoreGuard.Vault/Vault.cs`, Argon2id + AES-256-GCM) refuse de remplir un mot de passe sur
une page jugée dangereuse. Mesure sans navigateur : `demo/10-phishing-ia/eval` (11 arnaques sur 11, 0 fausse alerte).

## 10. Auto-défense : ce qui protège CoreGuard lui-même

| Protection | Code | Effet |
|---|---|---|
| Service non arrêtable | `ServiceHost.cs` (`CanStop = false`) | Bouton « Arrêter » grisé dans services.msc, `sc stop` refusé |
| Configuration verrouillée | `ServiceConfigLock.cs` | Tant que la protection tourne, les administrateurs ne peuvent ni passer le service en « Désactivé », ni changer son exécutable, ni le supprimer ; droits rétablis seulement après un arrêt par mot de passe |
| Processus durcis | `UserModeActionProvider.ProtectSelfAsync` | `taskkill /F` : accès refusé |
| Watchdog mutuel | `Watchdog.cs` | Tuer l'un relance l'autre ; Windows relance aussi le service s'il plante |
| Arrêt par mot de passe | `CoreGuard.Ipc/StopAuthentication.cs` | Défi-réponse HMAC, 5 essais puis 5 min de blocage |
| Quitter l'application | `AntivirusIA.UI/Services/BackgroundHost.cs` | Mot de passe de protection exigé (vérifié par le service) |

Limites restantes : un administrateur peut encore s'approprier l'objet service (privilège de prise de possession) ou
tuer les deux processus à la fois avec le privilège de débogage ; hors verrouillage d'urgence, le processus de
l'application n'est pas durci et peut être tué par le Gestionnaire des tâches (les modules du service continuent). Sans pilote noyau ni statut de processus protégé (réservé aux éditeurs certifiés par Microsoft),
ces portes restent ouvertes à un administrateur déterminé.

> **En clair.** Un antivirus est la première cible d'un attaquant : s'il peut l'éteindre, tout le reste tombe. CoreGuard
> verrouille donc sa propre porte (on ne peut ni l'arrêter, ni le désactiver, ni le tuer sans le mot de passe), et deux
> gardes se surveillent l'un l'autre (le *watchdog*). Le mot de passe n'est **jamais** stocké : seule une empreinte
> (PBKDF2, 600 000 tours de calcul) l'est, et il ne circule jamais en clair dans le tuyau (défi-réponse HMAC).

## 11. « Je cherche… » : index rapide

| Je cherche… | Fichier |
|---|---|
| L'endroit où tout est branché (application) | `AntivirusIA.UI/App.xaml.cs` |
| L'endroit où tout est branché (service) | `CoreGuard.Service/Program.cs`, puis `ProtectionWorker.cs` |
| Le calcul du score et les seuils 30 / 70 | `AntivirusIA.Core/Models/ScanResult.cs`, `Services/ScoringService.cs` |
| Ajouter une empreinte de malware | déposer un `.txt` dans `%LocalAppData%\CoreGuard\signatures\` (ou `AntivirusIA.Engines/Data/signatures.json`) |
| Ajouter une règle de contenu | `AntivirusIA.Engines/Data/rules.json` (format : motifs `hex` ou `text`, condition `all` / `any` / nombre) |
| Le jugement d'un script PowerShell | `CoreGuard.Service/ScriptScanner.cs` |
| La DLL AMSI | `CoreGuard.AmsiProvider/ComServer.cs`, `ScanClient.cs` ; compilation : `scripts/build-amsi-provider.ps1` |
| Les règles de comportement | `CoreGuard.Behavior/BehaviorRuleEngine.cs` |
| Les leurres anti-ransomware | `CoreGuard.RealTime/CanaryManager.cs`, `CoreGuard.Service/CanaryGuard.cs` |
| Qui a le droit de lire les mots de passe du navigateur | `CoreGuard.Service/CredentialAccessPolicy.cs` |
| Le scan mémoire | `CoreGuard.Memory/MemoryRegionClassifier.cs`, `CoreGuard.Service/MemoryGuard.cs` |
| Les seuils BadUSB | `CoreGuard.Devices/KeystrokeCadenceAnalyzer.cs` |
| Le presse-papiers | `CoreGuard.Privacy/ClipboardGuardian.cs`, `ClipboardAnalysis.cs` |
| L'activation / désactivation des modules de session | `AntivirusIA.UI/Services/ProtectionService.cs` (un bloc `Guard(...)` par module) |
| La liste des commandes acceptées par le service | `CoreGuard.Ipc/PipeServer.cs` + `IpcContract.cs` |
| Le mot de passe de protection | `CoreGuard.Ipc/StopAuthentication.cs` ; empreinte dans `C:\ProgramData\CoreGuard\protection.json` |
| La cascade anti-phishing | `CoreGuard.Extension/SiteAnalyzer.cs`, `PhishingLogic`, `TrustBase.cs` |
| Les consignes données au LLM | `AntivirusIA.AI/AiPromptBuilder.cs` |
| L'entraînement du modèle EMBER | `scripts/ml/train_ember_subset.py`, explications dans [IA-ENTRAINEMENT.md](IA-ENTRAINEMENT.md) |
| L'installateur et le zip | `CoreGuard.Setup/Installer.cs`, `scripts/build-setup.ps1` |
| Les spécimens de démonstration | `demo/01…13`, mode d'emploi dans [TESTING.md](TESTING.md) |

## 12. Lexique en français facile

| Mot | Ce que ça veut dire |
|---|---|
| **Service Windows** | Programme qui tourne en arrière-plan, sans fenêtre, démarré par Windows avant même la connexion |
| **SYSTEM / session 0** | Le compte le plus puissant de Windows, et l'« étage » séparé où tournent les services |
| **Named pipe** | Un tuyau de communication entre deux programmes du même PC |
| **PE** (*Portable Executable*) | Le format des `.exe` et `.dll` de Windows ; commence par les lettres `MZ` |
| **Import** | Une fonction de Windows qu'un programme annonce qu'il va utiliser (ex. « écrire dans la mémoire d'un autre programme ») |
| **Entropie** | Mesure du désordre des octets, de 0 (très répétitif) à 8 (aléatoire). Un contenu chiffré ou compressé est proche de 8 |
| **Packer** | Outil qui compresse ou chiffre un programme pour cacher son vrai code |
| **SHA-256** | Calcul qui donne une empreinte unique de 64 caractères pour un fichier |
| **Heuristique** | Un soupçon raisonnable, pas une preuve (« un programme caché dans Temp, c'est louche ») |
| **Signature numérique (Authenticode)** | Le « sceau » d'un éditeur sur son programme ; prouve qui l'a publié et qu'il n'a pas été modifié |
| **AMSI** | Une porte de Windows par laquelle PowerShell montre chaque script à l'antivirus avant de l'exécuter |
| **ETW** | Le journal interne de Windows, lisible en direct (création de processus…) |
| **PID** | Le numéro d'un programme en cours d'exécution |
| **Canari / leurre** | Faux fichier piège : le toucher trahit l'attaquant |
| **Infostealer** | Malware qui vole les mots de passe enregistrés dans le navigateur |
| **Injection mémoire / fileless** | Code malveillant placé directement dans la mémoire d'un autre programme, sans fichier sur le disque |
| **BadUSB / Rubber Ducky** | Clé USB qui se fait passer pour un clavier et tape des commandes à toute vitesse |
| **Clipper** | Malware qui remplace une adresse de portefeuille crypto copiée par celle de l'attaquant |
| **Phishing / OCR** | Faux site qui imite une marque ; l'OCR lit le texte affiché à l'écran pour repérer la marque imitée |
| **Machine learning** | Programme qui apprend des règles à partir d'exemples au lieu qu'on les écrive à la main |
| **LightGBM / ONNX** | L'algorithme d'apprentissage utilisé / le format standard du modèle livré |
| **AUC** | Note de qualité d'un classifieur, de 0,5 (hasard) à 1 (parfait) ; la nôtre : 0,980 |
| **Faux positif** | Fichier sain accusé à tort |
| **LLM / GGUF** | Grand modèle de langage (comme ChatGPT) / le format de fichier du modèle local |
| **Température** | Réglage de l'imagination du LLM ; 0,2 = réponses sobres et stables |
| **DACL / SDDL** | La liste « qui a le droit de faire quoi » sur un objet Windows, et son écriture en texte |
| **PBKDF2 / HMAC** | Calculs qui transforment un mot de passe en empreinte, et qui prouvent qu'on le connaît sans l'envoyer |
| **WFP** | Le moteur du pare-feu intégré à Windows |
| **Fail-open / fail-safe** | En cas de panne : laisser passer (pour ne rien casser) / bloquer ou se méfier (par prudence) |
