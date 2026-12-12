# Environnement de test

Procédure complète pour rejouer les tests du serveur MCP contre un
msfrpcd réel avec base de données. Machine de référence : Arch Linux,
Metasploit 6.5.13 (paquet `metasploit`), podman 6.2.1.

## 1. Base de données (conteneur jetable)

```bash
podman run --rm -p 127.0.0.1:5432:5432 \
  -e POSTGRES_DB=msf_database \
  -e POSTGRES_USER=msf \
  -e POSTGRES_PASSWORD=msfpass \
  docker.io/library/postgres:16-alpine
```

`~/.msf4/database.yml` doit pointer dessus :

```yaml
production:
  adapter: postgresql
  database: msf_database
  username: msf
  password: msfpass
  host: 127.0.0.1
  port: 5432
  pool: 75
  timeout: 5
```

## 2. Service RPC Metasploit

```bash
msfrpcd -P testpass -S -a 127.0.0.1 -p 55553 -f
```

(`-f` = premier plan : le daemon meurt avec son terminal, ce qui est
voulu pour un environnement de test. `-S` = pas de SSL, local uniquement.)

## 3. Environnement Python du serveur

```bash
cd ~/metasploit-mcp
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Attention : `mcp>=1.0.0,<2.0` est volontairement borné — le SDK 2.x a
supprimé l'API décorateurs utilisée par le serveur.

## 4. Smoke test (tous les outils)

```bash
.venv/bin/python test_mcp.py
```

## Variables d'environnement du serveur

| Variable | Défaut test | Rôle |
|---|---|---|
| `MSF_PASSWORD` | `testpass` | mot de passe msfrpcd |
| `MSF_SERVER` | `127.0.0.1` | hôte msfrpcd |
| `MSF_PORT` | `55553` | port msfrpcd |
| `MSF_SSL` | `false` | SSL RPC |

## Nettoyage

Le conteneur est jetable (`--rm`) : arrêt = suppression. Les données de
test (workspace `pentest-lab`) disparaissent avec lui.
