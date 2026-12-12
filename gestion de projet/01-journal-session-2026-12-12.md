# Journal de session — 12/12/2026 (session de fondation)

## Contexte
Départ : recherche d'un MCP Metasploit existant. Comparaison de
sideffect263/metasploit-mcp (juil. 2025, stdio, 12 outils) et
fishke22/MetasploitMCP (avr. 2025, fork GH05TCREW plus actif). Choix :
sideffect263, plus simple à brancher, plus récent.

## Décisions
1. **Fork** : dépôt créé chez LanaRequista (le connecteur GitHub de l'agent
   étant en lecture seule, un Personal Access Token a été fourni par
   l'humain pour l'écriture).
2. **Périmètre v1.1.0** : compléter le serveur avec ce qui manquait —
   base de données, workspaces, inspection d'options, check avant
   exploitation, validation des options requises.
3. **PostgreSQL en conteneur podman jetable** plutôt qu'installation système
   (contrainte de place disque ; ~100 Mo d'image vs paquet complet).
   Nettoyage préalable du cache pacman : 27 Go → `paccache -rk1`.
4. **Modélisation rétro-documentée** (`docs/03-specifications.md`) : le code
   préexistait (hérité), le document décrit le modèle tel qu'il est et
   devient la référence pour les évolutions. Validé par l'humain après
   deux tours de reformulation.
5. **Numérotation** : SemVer adopté (détail dans `03-conventions.md`).
   Version d'origine 1.0.0 → notre vague = **1.1.0**, tag + Release GitHub.

## Réalisé
- 8 nouveaux outils : `get_module_options`, `check_exploit`,
  `list_workspaces`, `switch_workspace`, `db_hosts`, `db_services`,
  `db_vulns`, `db_notes`.
- Fiabilité : validation des options requises avant `run_exploit`,
  coercition des booléens, options posées seulement si supportées par le
  module.
- Tests réels contre msfrpcd 6.5.13 : trois vagues de bugs trouvés et
  corrigés :
  1. SDK MCP 2.x incompatible → pin `mcp>=1.0.0,<2.0` dans requirements.txt
  2. API pymetasploit3 : `options` est une liste, détails via
     `optioninfo(nom)` ; pas de `option_defined`
  3. RPC : `db.workspace` n'existe pas → `db.add_workspace` +
     `db.set_workspace` (vérifié dans rpc_db.rb) ; les appels db.* prennent
     un hash d'options unique
- Validation end-to-end avec base vivante : portscan → hôte 127.0.0.1
  `alive`, services 5432/55553 `open`, dans le workspace `pentest-lab`.
- `test_mcp.py` : smoke test stdio de tous les outils (à conserver, il
  rejoue toute la validation).

## Écart consigné (leçon)
Le bug `switch_workspace` vient d'un appel RPC deviné au lieu d'être
vérifié dans la source. Correctif appliqué ET documenté dans la
modélisation. Règle retenue : vérifier la signature dans
`/opt/metasploit/lib/msf/core/rpc/v10/` AVANT de coder un nouvel appel.

## Environnement de l'humain
- Arch Linux, Metasploit 6.5.13 (paquet officiel), podman 6.2.1.
- MarkText packagé localement en `marktext-bin` (lecture Markdown + Mermaid).

## Prochaine session (proposé)
- Configurer le serveur MCP dans `~/.vibe/` pour pilotage par l'agent.
- Modéliser (dans 03-specifications.md d'abord) la vague 1.2.0 :
  Meterpreter riche, rapports `db.report`, buffers de session.
