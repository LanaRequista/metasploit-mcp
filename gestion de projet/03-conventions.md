# Conventions du projet

## Versionnage (SemVer)

`MAJEUR.MINEUR.CORRECTIF`

| Segment | Incrémenté quand | Exemple à venir |
|---|---|---|
| MAJEUR | rupture de compatibilité (signature d'un tool change) | 2.0.0 |
| MINEUR | nouvelle fonctionnalité sans casse | 1.2.0 (Meterpreter, rapports) |
| CORRECTIF | bugfix, comportement inchangé | 1.1.1 |

Chaque version = un tag git annoté + une GitHub Release avec changelog.

## Modélisation avant code

`docs/03-specifications.md` est le **verrou** : toute nouvelle
fonctionnalité s'y modélise d'abord (diagramme, invariants, justification),
est validée par l'humain, puis seulement ensuite codée. Si la réalité
contredit le modèle en cours de route : patch au document, écart consigné
au journal, STOP pour re-validation.

## Vérification des API avant implémentation

Toute signature RPC Metasploit se vérifie dans la source locale avant
d'être codée :
`/opt/metasploit/lib/msf/core/rpc/v10/` (rpc_db.rb, rpc_module.rb…).
Ne jamais deviner un nom d'appel — c'est l'origine du bug `switch_workspace`
v1.0.

## Règles de rédaction

- Relire et polir tout texte AVANT de le soumettre à validation.
- Diagrammes en Mermaid (rendus nativement par GitHub).
- Langue : français pour la gestion de projet et la modélisation,
  anglais pour le code et les messages d'outils (convention du projet
  d'origine conservée).

## Sécurité

- Test uniquement en local (127.0.0.1) ou en environnement autorisé.
- Les tokens GitHub ne se commitent JAMAIS dans le dépôt.
- `msfrpcd` en test : sans SSL, localhost uniquement, mots de passe jetables.

## Validation humaine

Aucun document ne passe en statut VALIDÉ sans relecture explicite de
l'humain. L'agent propose, l'humain tranche.
