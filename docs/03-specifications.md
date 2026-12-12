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

- **Meterpreter riche** (upload/download, screenshot) : pas modélisé, pas codé. À modéliser AVANT toute implémentation.
- **Rapports** (`db.report`) : idem — point d'entrée identifié, signatures à vérifier dans rpc_db.rb avant code.
- **Multi-sessions interactives** avec buffer : `interact_session` est un aller-retour simple ; un vrai flux modéliserait un objet Buffer par session.
- **Concurrentité** : INV-1 (connexion unique) n'est pas thread-safe documentée ; si deux tools tournent en parallèle sur la même connexion, comportement non garanti par pymetasploit3. À documenter/verrouiller si besoin.

---

*Statut : VALIDÉ par l'humain (Christophe) le 12/12/2026 après relecture
et reformulations. Ce document est la référence : toute évolution future
le modifie d'abord, le code ensuite.*
