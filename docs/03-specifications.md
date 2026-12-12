# Modélisation du serveur MCP Metasploit

> Document rétro-établi : le code existait avant ce schéma (hérité du projet
> d'origine, étendu par nous). Ce document décrit le modèle TEL QU'IL EST,
> avec les invariants que le code doit respecter. Toute évolution future
> part d'ici : on modifie ce document d'abord, le code ensuite.

## 1. Le monde, vu de haut

Le serveur est un **pont** entre deux mondes qui ne se comprennent pas :

- un **agent IA** (Vibe, Claude…) qui parle JSON-RPC via le protocole MCP ;
- un **framework d'exploitation** (Metasploit) qui parle msgpack/HTTP via son
  API RPC (`msfrpcd`), et qui possède une base de données PostgreSQL.

```
                            MCP 
┌─────────┐ (stdio, JSON-RPC)┌─────────────────┐ msgpack/HTTP ┌────────────┐
│Agent IA │────────────────► │ metasploit_mcp_ │ ───────────► │  msfrpcd   │
│(Vibe...)│ ◄─────────────── │ server.py       │ ◄─────────── │  (RPC API) │
└─────────┘                  └─────────────────┘              └─────┬──────┘
                                                                    │
                                                           SQL (ActiveRecord)
                                                                    │
                                                              ┌─────▼──────┐
                                                              │ PostgreSQL │
                                                              │(containers)│
                                                              └────────────┘
```

**Justification du pont** :
l'agent IA ne peut pas parler à msgpack ni garder une connexion permanente. 

Le serveur MCP est la seule passerelle : il traduit les commandes de l'agent, formatées en JSON, en appel RPC. En retour, la réponse msgpack est convertie en JSON.

## 2. Les trois couches de responsabilité

Le fichier unique du serveur contient en réalité **trois objets** aux
responsabilités séparées — c'est le principe « un objet = une aire de
responsabilité » :

| Couche                                                             | Responsabilité UNIQUE                                                     | Ne fait JAMAIS                             |
| ------------------------------------------------------------------ | ------------------------------------------------------------------------- | ------------------------------------------ |
| **Couche MCP** (`handle_list_tools`, `handle_call_tool`)           | Déclarer les 20 outils (schémas JSON), router l'appel, gérer les timeouts | Comprendre Metasploit                      |
| **Couche traduction** (les 20 fonctions `list_*`, `run_*`, `db_*`) | Traduire des arguments JSON en appels RPC et la réponse RPC en JSON       | Décider quoi faire                         |
| **Couche client** (`get_msf_client`, pymetasploit3)                | Maintenir LA connexion unique à msfrpcd                                   | Être appelée directement par la couche MCP |

**Invariants de connexion :**

- INV-1 : il n'existe qu'**une seule** instance de `MsfRpcClient` (variable
  globale `msf_client`). Toute la session partage le même jeton d'authentification.
- INV-2 : tout appel RPC passe par `asyncio.to_thread` — jamais d'appel RPC
  bloquant dans la boucle d'événements (sinon le serveur MCP entier se fige).
- INV-3 : tout appel est plafonné à 30 s (`asyncio.wait_for`). En cas de
  dépassement, le tool renvoie une erreur de timeout explicite en JSON :
  il ne rend jamais la main sans réponse.

## 3. Les entités métier

Ces entités vivent côté Metasploit ; le serveur MCP ne les **stocke** pas,
il les **lit et les écrit** par RPC. Mais ce sont elles qui portent les
invariants du domaine : il faut donc les modéliser.

**Schéma hérité** : le schéma décrit ici est celui de Metasploit, créé et
géré par ses migrations ActiveRecord. Le serveur MCP n'est qu'un
lecteur/écrivain par RPC : il ne définit aucune table, aucun index.
Le schéma réel contient d'ailleurs d'autres tables (creds, loot, clients,
tasks…) que nous ne modélisons pas car nos outils ne les exposent pas.

### 3.1 Diagramme entités-relations (base Metasploit)

```mermaid
erDiagram
    WORKSPACE ||--o{ HOST : "cloisonne"
    HOST ||--o{ SERVICE : "expose"
    HOST ||--o{ VULN : "présente"
    HOST ||--o{ NOTE : "documente"
    WORKSPACE ||--o{ NOTE : "cloisonne"
    WORKSPACE ||--o{ VULN : "cloisonne"

    WORKSPACE {
        int id PK
        string name UK
    }
    HOST {
        int id PK
        int workspace_id FK
        string address "IP unique par workspace"
        string state "alive / dead"
        string os_name
    }
    SERVICE {
        int id PK
        int host_id FK
        int port
        string proto "tcp / udp"
        string state "open / closed"
    }
    VULN {
        int id PK
        int host_id FK
        string name "ex: CVE-2017-0144"
    }
    NOTE {
        int id PK
        int host_id FK
        string ntype
        string data
    }
```

**Invariants de données :**

- INV-4 : **toute donnée appartient à un workspace**. Deux workspaces sont
  étanches : un hôte scanné dans `pentest-lab` n'apparaît pas dans `default`.
  (C'est pour ça que `db_hosts` prend `workspace` en argument.)
- INV-5 : un HOST est identifié par son adresse **dans** un workspace :
  la même adresse IP peut exister dans deux workspaces sans conflit.
- INV-6 : un SERVICE appartient à exactement un HOST. Un port ouvert sur
  une adresse sans hôte enregistré est impossible : c'est le scan qui
  crée l'hôte en premier.

### 3.2 Diagramme de classes runtime (côté msfrpcd)

```mermaid
classDiagram
    class MsfRpcClient {
        -une seule instance (INV-1)
        +call(methode, args)
    }
    class ModuleManager {
        +exploits / auxiliary / post / payloads
        +use(type, nom) Module
    }
    class Module {
        +options : liste de noms
        +optioninfo(nom) : {required, default, desc, type}
        +runopts : options positionnées
        +execute(payload?) : job_id
    }
    class SessionManager {
        +list : sessions actives
        +session(id) Session
    }
    class Session {
        +type "shell / meterpreter"
        +write(cmd) / read() : sortie
    }
    class JobManager {
        +list : jobs en cours
        +stop(job_id)
    }
    class DB {
        +hosts(opts) / services(opts)
        +vulns(opts) / notes(opts)
        +add_workspace(n) / set_workspace(n)
    }

    MsfRpcClient --> ModuleManager : gère
    MsfRpcClient --> SessionManager : gère
    MsfRpcClient --> JobManager : gère
    MsfRpcClient --> DB : requête
    ModuleManager --> Module : instancie
    SessionManager --> Session : ouvre
```

### 3.3 Cycle de vie d'une exploitation (le « workflow » métier)

```mermaid
flowchart TD
    A[1. get_module_options<br/>que propose ce module ?] --> B{2. check_exploit<br/>la cible est-elle vulnérable ?}
    B -- non vulnérable --> Z[abandon]
    B -- vulnérable --> C[3. run_exploit<br/>options requises validées]
    C --> D{4. list_sessions<br/>une session ouverte ?}
    D -- oui --> E[5. interact_session / run_post_module]
    E --> F[6. db_hosts / db_vulns<br/>le scan et l'exploit ont nourri la base]
    D -- non --> G[run_auxiliary : re-scanner<br/>le contexte a changé]
```

**Invariants de workflow :**

- INV-7 : `run_exploit` refuse de s'exécuter si une option requise sans
  valeur par défaut est manquante. On valide avant d'envoyer : le serveur
  n'exécute jamais un exploit à l'aveugle.
- INV-8 : une session est la conséquence d'un job d'exploit réussi ;
  on n'interagit qu'avec des sessions listées par `list_sessions`.
- INV-9 : `check_exploit` ne modifie JAMAIS la cible — il lance un job de
  vérification, pas d'exploitation.

## 4. Justification des choix (le « pourquoi » de chaque table/méthode)

| Choix                                                              | Pourquoi                                                                                                                                                                                              |
| ------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Serveur mono-fichier                                               | Hérité du projet d'origine ; 20 outils tiennent dans 1000 lignes. Rupture acceptable tant que le fichier reste lisible.                                                                               |
| Une seule connexion RPC                                            | L'authentification msfrpcd est un jeton global ; multiplier les clients multiplierait les connexions pour zéro gain.                                                                                  |
| `workspace` en argument de `db_*` et pas un état global du serveur | Deux agents (ou deux conversations) peuvent vouloir deux workspaces en même temps ; un état global casserait INV-4 silencieusement.                                                                   |
| `add_workspace` puis `set_workspace` dans `switch_workspace`       | `set_workspace` échoue si le workspace n'existe pas (vérifié dans rpc_db.rb:663) ; `add` est idempotent côté Metasploit. Le bug initial venait d'un appel `db.workspace` qui n'existe pas dans l'API. |
| Coercition `'true'`→`true` dans `_set_option`                      | L'agent IA envoie du JSON de haut niveau ; l'API RPC exige des booléens natifs. Le pont traduit — c'est son rôle (couche traduction).                                                                 |
| Validation des options requises côté serveur                       | msfrpcd renvoie une erreur Ruby brute ; l'agent IA a besoin d'un message actionnable (« Missing: CheckModule »).                                                                                      |
| `asyncio.to_thread` partout                                        | pymetasploit3 est synchrone (requests) ; sans ça, un scan de 5 min figerait le protocole MCP (INV-2).                                                                                                 |

## 5. Ce que ce modèle ne couvre pas (étiqueté, pas caché)

- **Meterpreter riche** (upload/download, screenshot) : pas modélisé, pas codé. À modéliser AVANT toute implémentation. → couvert en v1.2.0 (§ 6-11).
- **Reports** (`db.report`) : idem — point d'entrée identifié, signatures à vérifier dans rpc_db.rb avant code. → couvert en v1.2.0 (§ 6-11).
- **Multi-sessions interactives** avec journal : `interact_session` est un aller-retour simple ; un vrai flux modéliserait un objet journal par session. → couvert en v1.2.0 (§ 6-11, SessionJournal).
- **Concurrentité** : INV-1 (connexion unique) n'est pas thread-safe documentée ; si deux tools tournent en parallèle sur la même connexion, comportement non garanti par pymetasploit3. À documenter/verrouiller si besoin.

---

# v1.2.0 — Meterpreter riche (Actions), reports, journaux de session

> **Statut : VALIDÉ par l'humain (Christophe) le 12/12/2026.**
> Rien de ceci n'est codé. Les signatures RPC citées ont toutes été vérifiées
> dans `/opt/metasploit/lib/msf/core/rpc/v10/` et dans pymetasploit3 1.0.4
> (règle de la session précédente : pas d'appel deviné).

## 6. Découvertes préalables (vérifiées en source, 12/12/2026)

### 6.1 Il n'existe PAS de RPC « db.report » générant un document

`rpc_db.rb` expose uniquement :
- des **écritures** ciblées : `report_host`, `report_service`, `report_client`,
  `report_note`, `report_vuln`, `report_event`, `report_loot` ;
- des **lectures** : hosts, services, vulns, notes, events, loots.

L'hypothèse « rapports db.report » du journal de session était donc une
supposition. Conséquence de modélisation : le report est un **outil côté
serveur MCP** qui agrège les lectures existantes et écrit un Markdown dans
l'ExchangeZone. Aucun appel RPC nouveau côté Metasploit.

### 6.2 Le journal de session existe déjà côté msfrpcd

> **Nom** : « SessionJournal » (anciennement « journal », renommé sur
> décision humaine du 12/12/2026 : journal était un terme flou).

`rpc_session.rb` expose un **ring journal natif par session** :
- `ring_read(sid, ptr)` — lit depuis un pointeur de séquence ;
- `ring_last(sid)` — dernier numéro de séquence ;
- `ring_clear(sid)`, `ring_put(sid, data)` ;
- `meterpreter_read/write`, `shell_read/write` pour les aller-retours.

pymetasploit3 1.0.4 l'enveloppe dans `SessionRing` (méthodes `read(seq)`,
`last`, `clear`) accessible par `session.ring`.

Conséquence de modélisation : le serveur MCP ne stocke **pas** la sortie en
mémoire. Il ne conserve qu'un **curseur** (dernier seq lu) par session.
Le bornage est celui de msfrpcd lui-même (troncation tête native) : le
serveur ne peut pas déborder.

### 6.3 pymetasploit3 n'a aucun helper upload/download/screenshot

Ces opérations sont des **commandes Meterpreter** passées par `write` :
`upload <local> <remote>`, `download <remote> <local>`, `screenshot`.
Le `screenshot` écrit un fichier sur la **machine de msfrpcd** (loot) —
le serveur MCP doit donc le recopier dans l'ExchangeZone.

## 7. L'ExchangeZone (nouvelle entité)

> **Nom** : « ExchangeZone » — validé par l'humain le 12/12/2026.
> Le terme « sandbox » (hérité du premier jet) était impropre : un sandbox
> est un environnement d'exécution isolé, or rien ne s'exécute ici.
> C'est une zone de passage contrôlée pour des fichiers. L'adresse
> physique reste `~/metasploit-mcp/share/` (nom unix, sans espace).

```
~/metasploit-mcp/share/     ← créé par le serveur au démarrage si absent
├── files/                   ← upload/download de fichiers
└── reports/                 ← reports Markdown générés
```

**Responsabilité unique** : zone d'échange (ExchangeZone) de fichiers entre l'agent IA,
le serveur MCP et les cibles Meterpreter. Rien d'autre ne s'y écrit.

**Invariants :**

- INV-10 : tout chemin fourni par l'agent est **résolu** dans l'ExchangeZone
  (`Path.resolve()` + vérification de préfixe). Un chemin absolu, un `..`,
  un lien symbolique qui sort de l'ExchangeZone → **refus explicite en JSON**,
  aucune écriture.
- INV-11 : le serveur ne lit ni n'écrit **jamais** en dehors de l'ExchangeZone,
  à une exception près : la recopie du screenshot depuis le loot de msfrpcd
  (opération interne, chemin non contrôlable par l'agent).
- INV-12 : l'ExchangeZone n'est jamais supprimée ni purgée automatiquement ;
  c'est un acte humain volontaire (données de preuve d'un test d'intrusion).

## 8. Diagramme des relations — v1.2.0

```mermaid
classDiagram
    class ExchangeZone {
        +sous-répertoires figés : files/ et reports/
        -resolve(nom) Path | Refus(INV-10)
    }
    class SessionJournal {
        -curseur : dict~sid -> seq~ "dernier seq lu"
        +lire(sid) : sortie depuis cursor, puis maj
        +rembobiner(sid) : relecture depuis 0
        +effacer(sid) : ring_clear + cursor=0
        -meurt avec la session (INV-13)
    }
    class MeterpreterActions {
        +upload(sid, local, distant)
        +download(sid, distant, local)
        +screenshot(sid) -> fichiers dans share/files/
    }
    class Report {
        +generer(workspace) -> share/reports/report-WS-date.md
        -agrège hosts/services/vulns/notes/loots
    }
    MsfRpcClient --> SessionJournal : ring_read/ring_last
    MsfRpcClient --> MeterpreterActions : write/read meterpreter
    MsfRpcClient --> Report : lectures db.*
    ExchangeZone <-- MeterpreterActions : résout les chemins (INV-10)
    ExchangeZone <-- Report : écrit le Markdown
    Report ..> DB : lit hosts/services/vulns/notes/loots
```

## 8 bis. Objets et méthodes — forme tableaux (complément lisible des schémas)

Même contenu que le diagramme Mermaid ci-dessus, sous forme de tableaux
de lecture rapide (demande de l'humain, 12/12/2026 : les deux formes
cohabitent, le diagramme pour la vue d'ensemble, les tableaux pour le
détail).

### 8.1 ExchangeZone — la zone de passage des fichiers

**Responsabilité unique** : recevoir et servir tous les fichiers, rien d'autre.

| Élément | Rôle |
|---|---|
| Attribut `files/` | Fichiers échangés avec les cibles (screenshots inclus) |
| Attribut `reports/` | Reports Markdown générés |
| Méthode `résoudre(nom)` | Traduit un nom donné par l'agent en chemin réel DANS la zone ; refus si `..`, chemin absolu ou lien sortant (INV-10) |
| Méthode `créer()` | Construit l'arborescence au démarrage du serveur si absente |

Invariants : INV-10 (rien ne sort de la zone), INV-11 (une seule exception :
recopie interne du screenshot depuis le loot msfrpcd), INV-12 (jamais de
purge automatique).

### 8.2 SessionJournal — le journal par session

**Responsabilité unique** : relire la sortie d'une session sans y renvoyer
de commande. Appuyé sur le ring natif msfrpcd — il ne stocke rien lui-même.

| Élément | Rôle |
|---|---|
| Attribut `curseur` | Dictionnaire `id_session → dernier numéro lu` (le seul état du serveur) |
| Méthode `lire(id_session, from_start?)` | Lit le ring depuis le curseur (ou depuis 0), avance le curseur |
| Méthode `effacer(id_session)` | `ring_clear` + remise du curseur à 0 |
| Règle de vie | Le curseur disparaît avec la session (INV-13) |

Invariant : INV-14 — deux lectures successives sans commande entre les
deux ne renvoient pas deux fois la même sortie.

### 8.3 MeterpreterActions — les actions sur la machine contrôlée

**Responsabilité unique** : transférer fichiers et capturer l'écran, via
les commandes Meterpreter.

| Méthode | Signature | Effet |
|---|---|---|
| `upload` | `session_id, local_name, remote_path` | Dépose un fichier de `files/` sur la cible — refus si chemin hors zone ou session non-Meterpreter |
| `download` | `session_id, remote_path, local_name` | Ramène un fichier de la cible dans `files/` |
| `screenshot` | `session_id` | Capture l'écran, recopie du loot msfrpcd vers `files/` |

### 8.4 Report — le bilan de fin de test

**Responsabilité unique** : agréger la base en un document. Lecture
seule (INV-15).

| Élément | Rôle |
|---|---|
| Méthode `générer(workspace)` | Lit hosts, services, vulns, notes, loots → écrit `reports/report-<workspace>-<date>.md` |
| Dépendances | Consulte la DB Metasploit (lectures existantes), écrit dans l'ExchangeZone |

## 9. Les nouveaux outils (6)

| Outil | Signature | Ce qu'il fait | Refus si |
|---|---|---|---|
| `session_read_journal` | `session_id`, `from_start?` | Lit la sortie accumulée de la session via le ring natif, depuis le curseur (ou depuis 0 si `from_start`) | session inexistante |
| `session_clear_journal` | `session_id` | `ring_clear` + remise du curseur à 0 | session inexistante |
| `session_upload` | `session_id`, `local_name`, `remote_path` | Commande meterpreter `upload` ; `local_name` résolu dans l'ExchangeZone | chemin hors ExchangeZone (INV-10), session non-meterpreter |
| `session_download` | `session_id`, `remote_path`, `local_name` | Commande meterpreter `download` ; résultat dans `share/files/` | idem |
| `session_screenshot` | `session_id` | `screenshot` puis recopie du loot msfrpcd vers `share/files/` | session non-meterpreter |

Le sixième, pour le report : `generate_report(workspace)` — lit
hosts, services, vulns, notes **et loots** (les loots nécessitent d'exposer
la lecture `db.loots`, absente de la v1.1.0), agrège en Markdown daté dans
`share/reports/`, renvoie le chemin du fichier.

`interact_session` actuel est **conservé tel quel** : l'aller-retour simple
reste le mode par défaut ; le journal est une lecture complémentaire, pas un
remplacement (pas de rupture pour les appelants existants).

## 10. Invariants et justifications v1.2.0

- INV-13 : le curseur d'une session disparaît avec elle — pas de fuite
  d'état entre sessions. (Le ring natif meurt avec la session de toute façon.)
- INV-14 : `session_read_journal` est **idempotent** par défaut : deux appels
  successifs sans nouvelle commande ne renvoient pas deux fois la même
  sortie (le curseur avance). `from_start=true` seul re-relit l'historique.
- INV-15 : `generate_report` ne **modifie jamais** la base : lectures seules.

| Choix | Pourquoi |
|---|---|
| Ring natif + curseur au lieu d'un journal mémoire serveur | Le bornage et la troncation sont déjà ceux de msfrpcd ; un journal maison dupliquerait l'état et violerait la politique « serveur sans état ». Coût : un dict `sid -> seq` de quelques octets. |
| `db.loots` exposé dans `generate_report` et non comme outil séparé | Les loots n'ont d'usage pour l'agent que comme pièces jointes du report ; un outil de plus agrandit la surface sans usage identifié. Étiqueté « à revoir si besoin ». |
| Report en Markdown (pas PDF/HTML) | Lisible par l'agent IA ET par l'humain (MarkText) ; aucune dépendance de rendu. Passage PDF = décision ultérieure. |
| `screenshot` recopié depuis le loot msfrpcd | Le fichier naît côté msfrpcd (INV-11, exception documentée) ; l'agent ne voit jamais le chemin d'origine. |
| ExchangeZone dans le dépôt (`~/metasploit-mcp/share/`) | Colocalisé avec le projet, sauvegardé avec lui ; `share/` ajouté au `.gitignore` (données de preuve ≠ code). |
| Upload/download par commandes meterpreter (`write`) | Aucune API dédiée dans pymetasploit3 ni le RPC (vérifié § 6.3) ; c'est le seul chemin réel. |

## 11. Ce que la v1.2.0 ne couvre toujours pas

- Transfert de fichiers pour les sessions **shell** (non-meterpreter) :
  étiqueté — via `run_post_module` existant si besoin.
- Reports PDF/HTML, reports multi-workspaces.
- Purge automatique de l'ExchangeZone (interdite par INV-12).

*Statut de cette section : VALIDÉ par l'humain (Christophe) le 12/12/2026, après explication simplifiée bloc par bloc et feu vert explicite.*

---

*Statut : VALIDÉ par l'humain (Christophe) le 12/12/2026 après relecture
et reformulations. Ce document est la référence : toute évolution future
le modifie d'abord, le code ensuite.*

## 12. Retours/Patches — écarts constatés en test réel (12/12/2026)

> **Statut : § 12.1 VALIDÉ par l'humain (Christophe) le 12/12/2026**
> (bornage 1 Mo par session, confirmé à l'oral après question sur la
> suffisance du plafond). § 12.2 et 12.3 : étiquettes sans action.
> § 12.4 : correctifs déjà appliqués et tracés.
> (règle transverse : la phase de test contredit le modèle → patch au
> document, écart consigné, STOP).

### 12.1 Le ring natif n'existe pas dans msfrpcd 6.5.13 (H1 tombée)

Les tests réels contre msfrpcd 6.5.13 ont montré :
- `session.ring_read` / `ring_last` / `ring_clear` répondent
  « Session meterpreter does not support ring operations » ;
- vérifié dans `rpc_session.rb:592` : le RPC exige
  `s.respond_to?(:ring)` — et AUCUNE classe de session de Metasploit
  6.5.13 ne définit `ring`. Le RPC ring buffer est du code mort pour
  tous les types de session.

**Patch proposé pour § 8.2 (SessionJournal)** : abandon du ring natif ;
le journal devient un **buffer mémoire borné côté serveur** — le choix
initial de l'humain (« buffer borné mémoire », invalidé par nous au
profit du ring, rétabli par la réalité) :

- un buffer par session (liste d'entrées {seq, data}), alimenté par
  chaque commande passée par `interact_session` ou les actions
  Meterpreter (la sortie y est conservée) ;
- bornage : taille max par session (proposition : 1 Mo, troncation
  tête) — jamais de crash mémoire ;
- le curseur `sid → seq lu` est conservé tel quel : INV-13 et INV-14
  demeurent, seuls change le stockage (serveur au lieu de msfrpcd) ;
- `session_clear_journal` vide le buffer + le curseur.

Conséquence assumée : la sortie d'une commande tapée directement dans
msfconsole (hors serveur MCP) n'apparaîtra pas dans le journal — le
journal ne couvre que ce que le serveur a produit.

### 12.2 Limitation generate_payload (constat, sans correctif proposé)

`payload_generate` de pymetasploit3 ignore le paramètre format : l'outil
`generate_payload` ne produit que le stager brut, quelle que soit la
valeur de `format`. Étiqueté : limitation documentée ; la description de
l'outil sera corrigée pour ne pas promettre exe/elf. Un vrai besoin de
binaire → passer par `msfvenom` (hors périmètre du serveur RPC).

### 12.3 Screenshot sur Meterpreter Linux (constat, sans correctif)

Le Meterpreter x64/linux ne supporte pas `screenshot` (erreur stdapi).
L'outil renvoie l'erreur proprement (chemin explicite, pas de crash) —
comportement correct. La validation du chemin de fichier JPEG (H2) ne
peut se faire que sur une cible Windows — non vérifiable sur ce
banc de test.

### 12.4 Bugs corrigés pendant les tests (tracés, code déjà patché)

- `_fix_payload_options` : msfrpcd 6.5.13 rejette les options non
  scalaires ; pymetasploit3 expose `AutoLoadExtensions` comme liste.
  Corrigé dans `run_exploit`, `generate_payload`, `start_handler`.
  (Bug hérité v1.1.0, jamais testé en réel avant.)
- `session_download` : la commande meterpreter `download` traite la
  destination comme un répertoire — corrigé par téléchargement dans
  files/ puis renommage.

*Statut de cette section : PROPOSITION — re-validation humaine requise
(§ 12.1 notamment ; § 12.2 et 12.3 sont des étiquettes, sans action).*

### 12.5 Report : résumé des notes (VALIDÉ avec la recette humaine, 12/12/2026)

Constat de recette : la section Notes affichait le dictionnaire brut des
scanners — dont la page HTML complète — sur des dizaines de lignes.
Règle retenue : chaque note est résumée — le champ `data` de type
dictionnaire est aplati en `clé = valeur`, chaque valeur tronquée à 120
caractères, et le champ `content` (corps HTML brut) réduit à 150
caractères ; le type de note est lu sur la bonne clé (`type`).
Rien n'est supprimé de la base : la base garde l'intégralité, seul le
report résume.
