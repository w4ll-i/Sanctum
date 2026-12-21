# Sanctum v2 — Conception

Date : 2026-12-21 · Statut : validé par l'auteur le 2026-12-21

## 1. Intention

Sanctum est aujourd'hui une appli web auto-hébergée (React + Node/Express + SQLite, Docker), zero-knowledge
(Argon2id → HKDF → AES-256-GCM côté client). La v2 en fait un gestionnaire de mots de passe complet, à la
manière de Bitwarden, mais :

- **100 % open source et 100 % local** : l'auteur doit pouvoir comprendre et vérifier tout ce qui se passe ;
- **hébergeable sur un homelab sans aucun port ouvert sur Internet** ;
- **disponible partout** : Windows, Linux, macOS, Android (APK), navigateur (appli web/PWA), extension navigateur.

Pourquoi : c'est d'abord l'outil personnel de l'auteur et une pièce de portfolio GitHub. Il doit rester assez
simple pour que des proches ou des internautes l'installent et le configurent seuls, de A à Z.

## 2. Objectifs, non-objectifs, anti-objectifs

**Objectifs**
- Deux modes de synchronisation, au choix au premier lancement :
  - **Serveur** : un serveur sur le homelab, joint en Wi-Fi local ou via VPN ;
  - **Autonome** : pas de serveur ; les appareils du même compte se trouvent sur le même réseau (LAN ou VPN) et
    s'échangent les modifications.
- Synchro quasi temps réel quand les appareils sont joignables ; fonctionnement complet hors-ligne sinon.
- Passkeys : création, stockage, synchronisation et utilisation.
- Interface sobre, rapide, compréhensible : import, édition, dossiers (imbriqués), icônes (locales + personnalisées).
- Cryptographie robuste, avec résistance post-quantique là où le quantique menace réellement (échanges de clés et
  signatures entre appareils).
- Vérification des fuites (HIBP k-anonymity), activée par défaut et désactivable.
- Installation sans compilation : binaires publiés dans les Releases GitHub, image Docker pour le serveur.
- Dépôt crédible pour un portfolio : doc de sécurité, modèle de menaces, tests de la crypto, CI.

**Non-objectifs (v2)**
- iOS (compte Apple payant ; l'architecture doit le permettre plus tard).
- **Plusieurs personnes sur un même serveur.** Un serveur = un seul compte, celui de son propriétaire (comme la v1,
  qui ferme l'inscription après le premier compte). Pas d'invitations, pas d'admin, pas de partage, pas
  d'organisations. Un proche qui veut Sanctum installe le sien ou utilise le mode autonome. *(Décision de l'auteur.)*
- Hébergement cloud / service tiers ; relais Internet pour le mode autonome.
- Fournisseur de passkeys natif Windows/macOS au niveau du système (l'extension couvre le navigateur).

**Anti-objectifs (échec même si « ça marche »)**
- Une donnée en clair (mot de passe, clé, contenu d'élément) qui quitte l'appareil.
- Un fonctionnement qui exige d'ouvrir un port sur Internet.
- De la télémétrie, ou un appel réseau extérieur non annoncé à l'utilisateur.
- Des primitives cryptographiques « maison » : uniquement des implémentations reconnues.
- Deux implémentations divergentes de la crypto ou du format du coffre.

## 3. Contraintes

- Aucun port ouvert sur Internet. L'accès distant passe par le VPN de l'utilisateur. La doc doit être honnête :
  WireGuard brut demande un port UDP ouvert sur la box, Tailscale n'ouvre rien mais s'appuie sur leur serveur de
  coordination (métadonnées seulement), Headscale auto-hébergé demande d'exposer un port. Le coffre étant chiffré
  de bout en bout, aucun de ces intermédiaires ne voit de contenu.
- Le mode autonome ne fonctionne qu'entre appareils qui peuvent se joindre (même LAN ou même VPN). La découverte
  automatique (mDNS) ne traverse pas la plupart des VPN : il faut aussi une saisie manuelle d'adresse de pair.
- Le navigateur seul (appli web, extension) ne peut pas faire de découverte réseau ni écouter des connexions : en
  mode autonome, il passe par l'appli de bureau (voir §6.6).
- Les passkeys des sites utilisent les algorithmes imposés par le site (ES256, EdDSA…) : elles ne peuvent pas être
  post-quantiques. On garantit en revanche que leur stockage et leur synchro le sont.
- Licence actuelle « lecture seule » incompatible avec l'objectif : passage à une licence open source.

## 4. Approches envisagées

| | Approche | Bilan |
|---|---|---|
| A | Garder Node/Express + crypto TypeScript, Tauri pour bureau/Android | Rapide, mais crypto et sync en deux langages (JS + Rust) à garder identiques |
| **B** | **Cœur Rust unique (crypto, format, sync) en WASM + natif ; serveur Rust ; UI React conservée** | **Retenue.** Une seule implémentation auditable ; plus long (réécriture serveur + crypto) |
| C | Applis natives par plateforme | Écartée : 4 interfaces à maintenir |
| D | Flutter | Écartée : jette l'UI React, l'extension reste à part |

**Choix de l'auteur : B**, pour qu'il n'y ait qu'une seule implémentation de la partie sensible.

## 5. Architecture

```
                 ┌──────────────── sanctum-core (Rust) ────────────────┐
                 │ crypto · format du coffre · moteur de synchro ·     │
                 │ import/export · générateur · analyse des mots de passe│
                 └───────┬───────────────┬───────────────┬─────────────┘
                   WASM  │         natif │         natif │
          ┌──────────────┴───┐   ┌───────┴────────┐  ┌───┴──────────────┐
          │ Web app / PWA    │   │ Tauri 2        │  │ sanctum-server   │
          │ Extension (MV3)  │   │ bureau+Android │  │ (Axum + SQLite)  │
          └──────────────────┘   └────────────────┘  └──────────────────┘
                     UI React partagée (packages/ui)
```

Dépôt (proposition) :
```
crates/core        cœur Rust (lib, cible WASM + native)
crates/server      serveur Axum, binaire unique, Docker
crates/wasm        bindings wasm-bindgen du cœur
apps/ui            composants React partagés (repris de frontend/)
apps/web           appli web / PWA (servie par le serveur)
apps/desktop       Tauri 2 (Windows, Linux, macOS, Android) + plugin Kotlin
apps/extension     extension WebExtension MV3 (Chrome/Edge/Firefox)
docs/              SECURITY.md, modèle de menaces, guide homelab/VPN
```

### Le serveur est un pair comme un autre

Les deux modes utilisent **le même protocole de synchro**. En mode serveur, le serveur est simplement un pair
toujours allumé qui stocke des blobs chiffrés et relaie les changements. En mode autonome, les appareils se parlent
directement avec le même protocole. Un compte peut combiner les deux (serveur + pairs directs).

## 6. Conception détaillée

### 6.1 Hiérarchie de clés

- `master_key = Argon2id(mot de passe maître, sel aléatoire du compte)`. Paramètres stockés avec le compte et
  calibrés au premier lancement ; plancher 64 MiB / 3 itérations (mobile), cible 256 MiB sur bureau.
- `HKDF-SHA-512(master_key)` → `wrap_key` (déchiffre la clé de compte) et `auth_key` (authentification au serveur).
- `account_key` : 256 bits aléatoires, chiffrée par `wrap_key`. Changer le mot de passe maître ne re-chiffre que
  cette clé.
- Chaque élément a sa propre `item_key` aléatoire, chiffrée par `account_key`.
- Chiffrement symétrique : **XChaCha20-Poly1305** (nonces aléatoires de 192 bits, sans risque de collision),
  avec données associées = identifiant de l'élément + version du format (empêche l'échange de blobs).
- Symétrique 256 bits + Argon2id : déjà résistants au quantique (Grover ramène à ~128 bits effectifs).
- Kit de secours : une clé de récupération imprimable (optionnelle) qui chiffre aussi `account_key`.
- Hygiène mémoire : effacement des clés après usage (zeroize), verrouillage automatique, presse-papiers vidé.

### 6.2 Identité des appareils et post-quantique

- Chaque appareil génère une identité hybride : **X25519 + ML-KEM-768** (échange de clés) et
  **Ed25519 + ML-DSA-65** (signature). Une signature n'est valide que si les deux le sont.
- Le compte tient une **liste signée des appareils autorisés**, synchronisée comme un élément. Retirer un appareil
  = le retirer de la liste ; on fait tourner `account_key` et on re-chiffre les clés d'éléments.
- **Modèle de confiance** *(choix du concepteur, révisé le 2026-12-21 après revue de sécurité)* : la racine de
  confiance est le mot de passe maître. La liste des appareils n'est modifiable que par une **identité racine**
  dérivée du mot de passe maître (`hkdf(master_key, "sanctum/v2/devlist-root")`). Tout appareil déverrouillé peut
  ajouter ou révoquer un appareil, mais en **ressaisissant le mot de passe maître** ; il n'y a pas d'appareil
  « principal ».
  - Pourquoi : si les appareils signaient eux-mêmes ajouts et révocations, un appareil volé pourrait antidater ses
    opérations et garder (ou prendre) le contrôle. Avec la racine, un appareil volé sans le mot de passe ne peut
    rien changer, et un relais malveillant ne peut que retenir des opérations.
  - Les horodatages ne décident rien de l'autorité. La révocation est définitive (un identifiant révoqué ne revient
    jamais).
  - Changer le mot de passe maître fait tourner la racine (`RotateRoot`, signée par l'ancienne racine, avec un
    instantané des membres) : les opérations de l'ancienne racine sont ensuite ignorées. Deux rotations
    concurrentes depuis la même racine marquent la liste comme compromise (échec fermé) : il faut une nouvelle genèse.
  - Un appareil révoqué ne reçoit plus la nouvelle `account_key`, et ses modifications postérieures sont refusées.
  - Le mot de passe maître permet de récupérer la `account_key` chiffrée sur le serveur. Pour un appareil perdu ou
    volé, la révocation propose donc aussi de **changer le mot de passe maître**, et l'interface explique pourquoi.
  - Après une récupération par code de secours (mot de passe oublié), on repart d'une nouvelle liste d'appareils.
- **Sessions navigateur** *(choix du concepteur)* : l'appli web/PWA n'est pas un appareil appairé. Elle se connecte
  avec mot de passe maître + TOTP, reçoit une session courte, listée et révocable dans les réglages.
  L'extension, elle, est un appareil appairé (QR affiché par l'appli de bureau ou l'appli web).
- **Appairage** d'un nouvel appareil : l'appareil existant affiche un QR code (ou un code court) qui contient son
  adresse, l'empreinte de sa clé et un secret à usage unique. L'échange se fait par encapsulation hybride. Les deux
  écrans affichent un code de vérification à comparer. L'appareil existant transmet ensuite `account_key` chiffrée.
- Transport entre pairs : canal chiffré et authentifié mutuellement par les clés d'appareil, avec échange hybride
  (Noise ou TLS 1.3 avec X25519MLKEM768, au choix du constructeur, tant que c'est une implémentation reconnue).
  C'est une défense en profondeur : les contenus sont de toute façon chiffrés de bout en bout.

### 6.3 Authentification au serveur

- Le client envoie `auth_key`, que le serveur re-hache avec Argon2id (remplace BCrypt). Le serveur ne reçoit
  jamais rien qui permette de déchiffrer.
- Sessions : jetons courts + rafraîchissement avec rotation (comme la v1). Chaque appareil s'authentifie aussi par
  signature de sa clé d'appareil.
- 2FA TOTP du compte serveur conservée ; limitation de débit et verrouillage conservés.
- **Certificats** *(choix du concepteur)* : au premier démarrage, le serveur crée sa propre petite autorité de
  certification locale et signe son certificat avec.
  - Applis Tauri (bureau, Android) : rien à installer. L'empreinte est dans le QR d'appairage et le client la fixe
    (pinning).
  - Navigateur (appli web, PWA, extension) : un navigateur ne peut pas fixer un certificat. Il faut donc que la CA
    soit reconnue. L'assistant propose de télécharger la CA, avec la marche à suivre par système (Windows, Linux,
    macOS, Android). Alternative documentée : les certificats Tailscale. C'est une étape manuelle assumée, et
    l'assistant la présente clairement.

### 6.4 Synchronisation

- Chaque élément porte un identifiant, un horodatage **HLC** (horloge logique hybride, insensible aux dérives
  d'horloge), l'identifiant de l'appareil auteur et un numéro de version. Les suppressions sont des pierres tombales.
- Résolution : la version la plus récente selon HLC gagne **par élément**. La version perdante n'est pas jetée :
  elle va dans l'historique de l'élément, et l'interface signale le conflit pour qu'on puisse la restaurer.
- Échange par deltas : « donne-moi tout ce qui a changé depuis le curseur X ». Le serveur notifie en direct
  (WebSocket) ; les pairs aussi quand ils sont connectés.
- Mode autonome : découverte mDNS (`_sanctum._tcp`) + liste manuelle de pairs (pour le VPN). Le service n'écoute
  que sur les interfaces locales/VPN choisies, jamais sur une IP publique.
- Le serveur ne voit que : identifiants d'éléments, tailles, horodatages, blobs chiffrés. Pas les noms, URL,
  dossiers (eux aussi chiffrés).

### 6.5 Contenu du coffre

- Types d'éléments : identifiant (login), passkey, carte, note sécurisée, identité, TOTP intégré à un login.
- Dossiers imbriqués, favoris, icône par élément (jeu d'icônes local + image importée par l'utilisateur ;
  récupération du favicon du site **optionnelle et désactivée par défaut**, faite par le client).
- Historique des mots de passe par élément.
- Import : Bitwarden (JSON/CSV), Chrome/Edge/Firefox (CSV), KeePass (XML/CSV), 1Password (CSV), Sanctum v1.
  Migration v1 *(choix du concepteur)* : par export depuis la v1, puis import dans la v2. Pas de mise à jour sur place
  de la base v1.
  Export : chiffré (format Sanctum) ou en clair avec avertissement.
- Santé du coffre : fuites HIBP (k-anonymity, activé par défaut, interrupteur dans les réglages), mots de passe
  faibles, réutilisés, anciens.
- Générateur de mots de passe et de phrases de passe.

### 6.6 Passkeys

- Stockées comme élément : identifiant de site (rpId), handle utilisateur, clé privée, compteur, nom affiché.
- **Navigateur** : l'extension intercepte `navigator.credentials.create/get` et propose Sanctum à la place (ou en
  plus) de l'authentificateur du navigateur.
- **Android** : fournisseur d'identifiants via l'API Credential Manager (Android 14+), dans un plugin Kotlin Tauri,
  pour les mots de passe et les passkeys dans les applis et Chrome.
- Fournisseur natif bureau (Windows Hello / macOS) : hors périmètre v2.

### 6.7 Extension navigateur

- WebExtension MV3 (Chrome/Edge, Firefox), cœur en WASM, UI React partagée.
- Remplissage automatique, proposition d'enregistrement, générateur, passkeys, recherche rapide (raccourci).
- Mode serveur : se synchronise directement avec le serveur.
- Mode autonome : se connecte à l'appli de bureau locale (native messaging), qui fait la synchro.

### 6.8 Applis

- **Bureau (Tauri)** : coffre complet, synchro (les deux modes), icône dans la barre système, déverrouillage par
  biométrie quand le système le permet (Windows Hello, etc.) en plus du mot de passe maître.
- **Android (APK via Tauri)** : coffre complet, synchro, remplissage automatique, déverrouillage biométrique,
  captures d'écran bloquées sur les écrans sensibles.
  - Version minimale *(choix du concepteur)* : Android 9. Remplissage des mots de passe via AutofillService ;
    passkeys via Credential Manager à partir d'Android 14 uniquement.
  - Synchro en arrière-plan *(choix du concepteur)* : le téléphone n'est pas un pair toujours allumé. Il synchronise
    à l'ouverture, au déverrouillage et lors d'un remplissage, plus une synchro périodique système en mode serveur.
    Pas de service permanent ni de notification persistante. En mode autonome, téléphone + PC se synchronisent quand
    l'appli est ouverte sur le même réseau.
- **Web / PWA** : servie par le serveur ; mode serveur uniquement ; installable sur l'écran d'accueil (cas « je me
  connecte en VPN et j'ouvre la page »).

### 6.9 Premier lancement

- Serveur : `docker compose up -d`, puis assistant web (nom de l'instance, premier compte), comme la v1.
- Appli : un seul choix au départ :
  1. « Me connecter à mon serveur » (scanner le QR affiché par le serveur ou saisir l'adresse) ;
  2. « Créer un coffre autonome sur cet appareil » ;
  3. « Ajouter cet appareil à un coffre existant » (QR affiché par un autre appareil).
- Guide homelab/VPN dans `docs/` : LAN seul, WireGuard, Tailscale, Headscale, avec ce que chacun implique.

### 6.10 Interface

- Reprise de l'UI v1 (React, Tailwind, Zustand), déplacée dans `apps/ui` et adaptée au mobile.
- Sobre : liste à gauche (dossiers), détail à droite ; une colonne sur mobile ; recherche instantanée ;
  raccourcis clavier conservés.

## 7. Qualité, tests, publication

- Cœur : vecteurs de test pour chaque primitive ; tests qui vérifient que WASM et natif produisent exactement les
  mêmes sorties ; tests de propriétés sur la synchro (ordre d'arrivée quelconque → même état final) ; fuzzing des
  parseurs (import, format du coffre, protocole).
- CI GitHub Actions : tests, puis à chaque tag : image Docker du serveur, installeurs Windows/Linux/macOS (non
  signés au départ), APK signé avec la clé du projet, archives de l'extension.
- Docs : README refait, `SECURITY.md` (signalement des failles), modèle de menaces (ce que Sanctum protège et ne
  protège pas : appareil compromis, enregistreur de frappe, etc.), description du format et du protocole.
- Licence open source (AGPL-3.0 proposée ; MIT possible).

## 8. Étapes de livraison (ordre proposé)

1. **Cœur Rust** : clés, chiffrement, format du coffre, sync, import/export, tests. Bindings WASM.
2. **Serveur Rust + appli web** sur le cœur WASM : parité avec la v1 (comptes, coffre, TOTP, santé, import).
3. **Bureau Tauri** : mode serveur, puis mode autonome (mDNS, appairage QR, pairs manuels).
4. **Extension** : remplissage, enregistrement, passkeys, liaison avec l'appli de bureau.
5. **Android** : APK, remplissage et passkeys via Credential Manager, biométrie.
6. **Publication** : CI de release, docs, migration depuis la v1.

Chaque étape livre quelque chose d'utilisable.

## 9. Laissé au constructeur

- Choix des crates précises (RustCrypto, implémentations ML-KEM/ML-DSA, rustls ou snow), tant qu'elles sont
  maintenues et reconnues.
- Schéma SQLite exact, format binaire du coffre (versionné), détail du protocole de sync.
- Calibrage précis d'Argon2id par appareil.
- Organisation interne des composants React.
