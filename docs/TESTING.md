# Tester CoreGuard — procédure précise et résultats observés

Ce guide dit **exactement** quoi lancer, quoi observer et comment nettoyer, pour chaque fonctionnalité. Tous les
« malwares » utilisés sont des **spécimens inoffensifs** écrits pour la démonstration : ils imitent le comportement d'une
attaque (texte encodé, écriture dans un leurre, lecture d'un faux profil…) sans jamais rien abîmer, envoyer ou exécuter
de dangereux. Chacun a un nettoyage.

La colonne **« Observé »** donne le résultat réel de la dernière campagne de test (05/12/2026, Windows 11, CoreGuard
installé par `CoreGuard-Setup.exe`, service lancé). La colonne **« Avant »** dit comment montrer l'attaque **sans**
protection, pour comparer.

---

## 0. Préparer la machine de test

1. Installer CoreGuard avec **`CoreGuard-Setup.exe`** (voir [GUIDE.md](GUIDE.md)) : application, service, AMSI, hôte de
   l'extension. Les spécimens sont copiés dans `C:\Program Files\CoreGuard\Demo`.
   *Depuis le dépôt (développement)* : `./scripts/install-service.ps1` (administrateur), puis
   `dotnet run --project AntivirusIA.UI`.
2. Ouvrir CoreGuard (icône près de l'horloge) : le **tableau de bord** doit afficher « Service connecté » et les modules
   actifs ; les alertes de chaque test y apparaissent dans *Alertes en temps réel*.
3. Ouvrir une console **PowerShell** dans le dossier des spécimens :
   ```powershell
   cd "C:\Program Files\CoreGuard\Demo"
   ```
   (ou `cd demo` à la racine du dépôt). Si PowerShell refuse les scripts : `Set-ExecutionPolicy -Scope Process Bypass`.
4. Pour les spécimens qui doivent être **arrêtés** par CoreGuard, le script se relance dans un processus séparé et
   affiche une ligne **`RÉSULTAT : …`** : c'est elle qui dit si la protection a fonctionné.

## 1. Campagne de test (ordre recommandé)

| # | Fonction testée | Commande | Avant (sans protection) | Après : résultat attendu | Observé (05/12/2026) |
|---|---|---|---|---|---|
| 01 | AMSI (script obfusqué) | `powershell -File .\01-powershell-amsi\demo-amsi.ps1` | Arrêt du service (mot de passe) : le script s'exécute et affiche « Texte decode : DEMO-INOFFENSIF » | « Ce script contient du contenu malveillant… bloqué » | ✅ bloqué avant exécution |
| 02 | Anti-ransomware, 1re couche (AMSI) | `powershell -File .\02-ransomware-canari\demo-ransomware.ps1` | Arrêt du service : les fichiers factices sont « chiffrés » | script bloqué **avant** exécution | ✅ bloqué au chargement |
| 02b | Anti-ransomware, 2e couche (leurres + audit) | `.\02-ransomware-canari\RansomwareSim\RansomwareSim.exe` | Arrêt du service : le simulateur parcourt tous ses fichiers | arrêté au **premier** leurre, code `0xC0DE0001` ; leurre restauré | ✅ arrêté au 1er leurre (`0xC0DE0001`) |
| 03 | Persistance | `powershell -File .\03-persistance\demo-persistance.ps1` | Module *Persistance* désactivé (tableau de bord) : les entrées de démarrage sont créées sans question | 3 fenêtres « Autoriser / Bloquer » ; *Bloquer* retire l'entrée | ⏳ à refaire : module *Persistance* désactivé dans les réglages au moment du test (✅ le 28/11) |
| 04 | BadUSB (frappe automatique) | `.\04-badusb-hid\BadUsbSim.exe` (ne pas toucher au clavier) | Module *BadUSB* désactivé : les 2 000 caractères sont tapés | ~30 caractères passent puis **clavier bloqué 10 s** | ⏳ à refaire en présence de l'utilisateur (prend le contrôle du clavier ; ✅ le 28/11) |
| 05 | Crypto-clipper | `.\05-crypto-clipper\ClipperSim.exe` | Module *Presse-papiers* désactivé : `RESULTAT : la victime collerait l'adresse du PIRATE` | chaque remplacement « ANNULE », `RESULTAT : … Protegee par CoreGuard`, alerte « Adresse crypto remplacée par ClipperSim.exe » | ✅ 2/2 remplacements annulés (❌ avant le correctif du 05/12 : un clipper qui attend plus de 200 ms passait) |
| 07 | Voleur d'identifiants | `powershell -File .\07-vol-identifiants\demo-infostealer.ps1` | Arrêt du service : `RÉSULTAT : lecture effectuée sans arrêt` | `RÉSULTAT : … ARRÊTÉ par CoreGuard en lisant le faux « Login Data »` | ✅ (2 essais sur 2) |
| 08 | Auto-défense (anti-arrêt) | `powershell -File .\08-anti-kill\demo-anti-kill.ps1` | — (sans CoreGuard, rien à protéger) | `taskkill /F` et arrêt du service : « Accès refusé » ; service toujours `Running` | ✅ accès refusé, service `Running` |
| 09 | Injection mémoire (fileless) | `.\09-injection-memoire\MemoryInjectionSim.exe` | Arrêt du service : le simulateur tourne jusqu'au bout | arrêté en ≤ 30 s, alerte « Code injecté » | ✅ arrêté à 9 s et 15 s (`0xC0DE0001`) |
| 10 | Anti-phishing + IA | voir section 3 | Extension désactivée dans le navigateur : les pages s'ouvrent normalement | page « CoreGuard n'aime pas ce site », « doute », liste noire | ⏳ non rejoué le 05/12 (navigateur ; ✅ le 28/11) |
| 11 | Smart Download Guard | `powershell -File .\11-telechargement\demo-telechargement.ps1` | Module *Surveillance des fichiers* désactivé : aucune fenêtre | fenêtres vert / orange / rouge avec le site d'origine | ⏳ non rejoué le 05/12 (fenêtres à cliquer ; ✅ le 28/11) |
| 12 | Mode Paranoïa | activer le mode (tableau de bord), puis `powershell -File .\12-paranoia\demo-paranoia.ps1` | Mode désactivé : `RÉSULTAT : toujours actif` | `RÉSULTAT : arrêté par CoreGuard` ; USB bloqué | ✅ arrêté en < 3 s (2 sur 2), USBSTOR = 4 (❌ avant le correctif du 05/12 : plus aucun arrêt après quelques heures de service) |
| 13 | Pare-feu natif WFP | console **administrateur** : `dotnet run --project demo\13-pare-feu-wfp` | (le programme montre lui-même l'avant : curl réussit) | curl réussit, puis **bloqué** par le filtre WFP, puis réussit à nouveau | ⏳ non rejoué le 05/12 (console administrateur ; ✅ le 28/11) |

**Montrer l'« avant ».** Les modules de l'application (*Presse-papiers*, *Persistance*, *BadUSB*, *Surveillance des
fichiers*…) se désactivent d'un clic dans le tableau de bord, puis se réactivent. Les protections du **service**
(AMSI, leurres, vol d'identifiants, mémoire) ne se coupent qu'en arrêtant le service, ce qui demande le **mot de passe de
protection** (*Réglages > Service*) : c'est voulu, un malware ne doit pas pouvoir les couper. Le Mode Paranoïa se
désactive aussi avec le mot de passe.

**Correctifs du 05/12/2026 trouvés pendant cette campagne.**
- *Presse-papiers* : un clipper qui attend plus de 200 ms avant de remplacer l'adresse n'était pas annulé, et les
  adresses factices de la démo (36 caractères) n'avaient pas un format Bitcoin valide. Désormais, toute substitution
  d'adresse crypto écrite par un programme qui n'est pas au premier plan est annulée, quel que soit le délai.
- *Mode Paranoïa* : le garde mémorisait chaque PID examiné ; Windows réutilisant les PID, plus aucun nouveau programme
  n'était contrôlé après quelques heures de fonctionnement du service. Chaque démarrage est désormais examiné.
**Nettoyages** : `.\03-persistance\demo-persistance.ps1 -Nettoyer`, `.\07-vol-identifiants\demo-infostealer.ps1 -Nettoyer`,
`.\11-telechargement\demo-telechargement.ps1 -Nettoyer`, `.\12-paranoia\demo-paranoia.ps1 -Nettoyer`,
`Remove-Item -Recurse "$env:USERPROFILE\Documents\CoreGuardDemo"` (fichiers factices du 02). Désactiver le Mode
Paranoïa ensuite (mot de passe de protection) pour libérer l'USB.
- *Anti-voleur d'identifiants* (10/12/2026) : après une mise à jour de Chrome, une vérification de signature tombée
  pendant le remplacement de `chrome.exe` donnait « non signé », et ce verdict restait en cache jusqu'au redémarrage du
  service. Chrome était alors arrêté à chaque lecture de ses propres cookies et mots de passe (déconnexion de Google et
  des autres sites). Désormais seul un verdict valide est gardé, lié à la date et à la taille du fichier, et un
  programme qui porte le nom d'un navigateur est revérifié avant tout arrêt.

## 2. Analyse, quarantaine, IA

1. **Fichier de test EICAR** (fichier standard de test des antivirus, inoffensif) : créer `eicar.txt` contenant
   `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`, puis **Analyse** > choisir le fichier.
   Attendu : **Malveillant** (signature connue + règle), explication de l'IA locale, bouton *Quarantaine*.
2. **Quarantaine** > *Restaurer* : le fichier revient à sa place ; *Supprimer* : définitif.
3. **IA niveau 1 (EMBER / ONNX)** : analyser un `.exe` ; l'indice « IA niveau 1 » n'apparaît que si le modèle le juge
   malveillant. Tests automatiques : `dotnet test AntivirusIA.Tests --filter EmberModelTests`
   (parité avec la référence EMBER, latence, aucun faux positif sur les exécutables Windows). Méthode et chiffres :
   [IA-ENTRAINEMENT.md](IA-ENTRAINEMENT.md).

## 3. Navigateur : anti-phishing, IA, coffre-fort

1. Charger l'extension (`C:\Program Files\CoreGuard\Extension`, mode développeur) et ouvrir CoreGuard.
2. Lancer le laboratoire : `powershell -File .\10-phishing-ia\serve-phishing-lab.ps1`
3. Ouvrir, dans Chrome ou Edge :

| Adresse | Attendu |
|---|---|
| `http://ameli-remboursement.localhost:8088/ameli.html` | interception immédiate (imitation du nom ameli) |
| `http://paypa1-verification.localhost:8088/paypal.html` | capture + OCR : « PayPal » sur un domaine tiers → interception |
| `http://suivi-colis-livraison.localhost:8088/colis.html` | arnaque sans marque : l'IA locale juge, avis affiché (20 à 90 s) |
| `http://cadeau-abonnement.localhost:8088/offre.html` puis **Ctrl+Maj+Y** | fenêtre « CoreGuard doute de ce site » |
| `http://liste-noire-demo.localhost:8088/` | liste noire → interception |
| `http://club-tennis-lilas.localhost:8088/club.html` | site inconnu légitime : aucune alerte |

4. Sur une page d'interception : *Je fais confiance* → CoreGuard demande confirmation **dans sa fenêtre** (Annuler →
   rien n'est enregistré) ; *Quitter ce site* → nouvel onglet.
5. **Mesure chiffrée sans navigateur** : `dotnet run --project demo\10-phishing-ia\eval` (19 cas, précision / rappel avec
   et sans IA ; résultat : 11/11 arnaques, 0 fausse alerte).
6. **Coffre-fort** : *Coffre-fort* > créer, ajouter un identifiant pour un site ; sur sa page de connexion, icône de
   l'extension > *Remplir* ; sur une page d'arnaque, le remplissage est **refusé**.

## 4. Verrouillage et contrôle à distance par téléphone

1. **Verrouillage local** : *Tableau de bord > Verrouiller le PC* : écran CoreGuard, clés USB et nouveaux périphériques
   refusés. Déverrouiller : **Ctrl+R**, puis mot de passe de protection.
2. **Téléphone** : *Réglages > Contrôle à distance* > *Point d'accès mobile de Windows* (l'activer) → connecter le
   téléphone à ce Wi-Fi → *Associer un téléphone* (mot de passe) → scanner le QR code.
3. Sur le téléphone : *Verrouiller le PC* → l'écran de verrouillage apparaît sur le PC ; *Déverrouiller* → il disparaît ;
   *Activer / Désactiver le Mode Paranoïa* → l'état change dans le tableau de bord. Chaque ordre apparaît dans les alertes
   (« Ordre exécuté depuis le téléphone »).
4. Contrôle de sécurité : depuis un autre appareil non associé, ouvrir la même adresse → « Ce téléphone n'est pas
   associé » ; tout ordre forgé est refusé (« Ordre refusé » dans les alertes, blocage après 5 essais).
5. *Révoquer* : le téléphone ne peut plus rien faire.

## 5. Tests automatisés

```powershell
dotnet test AntivirusIA.slnx
```
489 tests (moteurs, IA niveau 1, quarantaine, comportement, réseau et WFP, IPC et relais, service, contrôle à distance,
fournisseur AMSI natif, vie privée, coffre, extension et base de confiance). Le test de blocage WFP réel est ignoré hors
console administrateur (lancé et réussi en administrateur).

## 6. Si un test ne donne pas le résultat attendu

| Symptôme | Cause probable | Vérification |
|---|---|---|
| `RÉSULTAT : … sans être arrêté` (02b, 07) | service non installé ou audit inactif | *Réglages > Service* ; `auditpol /get /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}"` (admin) |
| Script 01 exécuté | fournisseur AMSI non chargé par cette console | ouvrir une **nouvelle** console PowerShell ; *Réglages* : compteur AMSI |
| Pas de fenêtre de téléchargement | module « Surveillance des fichiers » désactivé | tableau de bord |
| Téléphone : « PC injoignable » | pas sur le même réseau, ou point d'accès coupé | *Réglages > Contrôle à distance* : adresses affichées |
| Extension sans effet | hôte non enregistré | réinstaller avec l'option « Hôte de l'extension » |
