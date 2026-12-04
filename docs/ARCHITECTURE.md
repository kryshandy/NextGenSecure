# Architecture de CoreGuard : qui fait quoi, où est le code, où sont les données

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
| ↳ anti-voleur d'identifiants | `CredentialGuard.cs`, `CredentialTargets.cs`, `CredentialAccessPolicy.cs` | Audit en lecture des fichiers des navigateurs, seul le navigateur signé est autorisé | Service |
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

## 5. Auto-défense : ce qui protège CoreGuard lui-même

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
