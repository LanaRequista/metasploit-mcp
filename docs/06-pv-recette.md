# PV de recette — v1.2.0

> **Statut : VALIDÉ par l'humain (Christophe) le 12/12/2026.**
> Red-team mené par l'agent le 12/12/2026 (faiblesses corrigées et
> re-testées), puis recette **humaine** le même soir : l'opérateur a
> piloté les outils en conditions réelles (scan de sa machine, balayage
> du réseau wifi, scan de sa Freebox, recensement des vulnérabilités,
> génération et lecture du report) et a porté un jugement favorable
> (« oui le report est ok »). Action corrective de l'opérateur suite au
> report : mot de passe d'administration de la Freebox renforcé.
> Constat non bloquant consigné pour la prochaine vague : la section
> Notes du report affiche le dictionnaire brut des scanners (HTML
> complet) — résumé/troncature à prévoir.

## Red-team — attaques menées sur le livrable v1.2.0 (12/12/2026)

Posture : l'agent attaque son propre travail. Attaques exécutées en local
(client RPC factice, pas de msfrpcd requis) — venv jetable, aucune
installation système.

### Attaque 1 — Résolveur ExchangeZone (9 cas + symlink)

| Cas | Résultat |
|---|---|
| nom simple `doc.pdf` | accepté, dans la zone |
| chemin absolu `/etc/passwd` | refusé (INV-10) |
| `../../etc/passwd` | refusé |
| vide, `None` | refusé |
| `sub/../../x` | refusé |
| unicode, nom de 10 000 caractères | accepté, dans la zone (bénin) |
| symlink `evil_link → /etc` puis `evil_link/passwd` | **refusé** — le lien ne traverse pas |
| `..\x` (backslash) | accepté — étiqueté : légal sous Linux, à revoir si le serveur tournait sous Windows |

**Verdict : tient.**

### Attaque 2 — Évasion de l'ExchangeZone par le workspace (FAIBLESSE → corrigée)

`generate_report(workspace="../../evil")` construisait le nom de fichier
`report-../../evil-….md` SANS passer par le résolveur : le composant `..`
pouvait faire sortir l'écriture de `reports/` (violation INV-10).
L'attaque a échoué par accident (dossier parent absent), pas par
conception.

**Correctif** : le nom de fichier du report passe désormais par
`exchange_zone_resolve`. Re-attaque : `../../evil` → refus explicite ;
`pentest-lab` → OK. **Tient.**

### Attaque 3 — Fuite des curseurs de journal (FAIBLESSE → corrigée)

Les curseurs `sid → seq` survivaient à la mort naturelle des sessions
(seul `session_clear_journal` les nettoyait) — violation de INV-13
(« le curseur disparaît avec la session »).

**Correctif** : toute lecture de journal purge les curseurs des sessions
qui n'existent plus. Re-attaque : curseur orphelin « 99 » purgé. **Tient.**

### Attaque 4 — Journal : comportement nominal déroulé sur faux client

Lecture 1 (seq 0 à 5) OK ; lecture 2 sans nouvelle commande → vide
(INV-14 idempotence OK) ; `from_start` → relecture complète ;
`clear` → journal vidé et curseur retiré. **Tient.**

### Attaque 5 — Report : formes de réponses RPC inattendues

`_rows` déroulé avec dict à clé, liste, dict sans la clé attendue, None :
aucun crash, 0 à n lignes selon la forme. **Tient.**

### Non couvert par ce red-team (déferré aux tests réels)

- H1 (forme de `ring.read(seq)` en réel), H2 (chemin du screenshot dans
  la sortie), H3 (délais write→read).
- Attaques nécessitant une vraie session Meterpreter (upload/download/
  screenshot), une vraie base (report sur données vivantes), et les
  pannes d'environnement (msfrpcd coupé, base absente) — la couche
  gestion d'erreurs est en place (messages explicites), mais non
  constatée en réel.
