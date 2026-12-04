# Operations — deploy, backups and restore

**English** | [Português](OPERATIONS.pt-BR.md)

Everything runs on one VM with `docker compose`: Postgres, the API, Caddy (automatic HTTPS) and a
daily encrypted backup. Idle, the stack uses about 100 MB of RAM, so a 1 GB VM is enough
(Google Cloud e2-micro, for example).

## 1. First deploy

1. **VM:** Ubuntu 24.04, ports 80 and 443 open in the cloud firewall. Install Docker:
   `curl -fsSL https://get.docker.com | sudo sh`. On a 1 GB VM, add 2 GB of swap.
2. **Code:** clone the repository (a read-only *deploy key* if it is private). The server only uses
   `docker-compose.yml`, `deploy/` and `.env.example`; images come ready from the GHCR.
3. **Images:** published by CI on every push to `main` (`ghcr.io/<owner>/template-api` and
   `template-backup`). Private repository: `docker login ghcr.io` with a classic token that only has
   `read:packages`.
4. **`.env`:** `cp .env.example .env` and fill it in. Generate each secret as the file says. With no
   domain yet, `SITE_DOMAIN=<ip-with-dashes>.sslip.io` already gets a Let's Encrypt certificate.
5. **Up:** `docker compose pull && docker compose up -d`. Check:
   - `docker compose ps` — everything `healthy`; `migrate` exited with code 0;
   - `docker compose logs migrate` — "usuário do banco com privilégio mínimo pronto" (least-privilege
     user ready) and "banco preparado" (database prepared);
   - `curl https://SITE_DOMAIN/health` → `{"status":"ok"}`.
6. **Update:** `git pull && docker compose pull && docker compose up -d`.
   **Roll back:** `IMAGE_TAG=sha-xxxxxxx` in `.env` and the same commands.

## 2. Why the API cannot drop the database

The API connects as `template_app` (`DB_APP_USER`), prepared by the `migrate` container
(`crates/app/src/hardening.rs`). That user:

- is not a superuser and cannot create databases or roles;
- cannot create, alter or drop tables, nor `TRUNCATE`;
- cannot update or delete history tables (`APPEND_ONLY` in `hardening.rs`);
- has no access to the migrations table;
- runs with `statement_timeout = 15s` and at most 40 connections.

The database owner's password (`POSTGRES_PASSWORD`) only exists in the `migrate` and `db-backup`
containers, never in the process that serves the internet.

## 3. Encrypted backups

The `db-backup` container runs `pg_dump` once a day. With `BACKUP_AGE_RECIPIENT` set, the file is
encrypted with [age](https://age-encryption.org) using a **public** key: the server can only lock
files. The private key stays **off the server**, so whoever breaks into it cannot read the backups.

Generate the key pair once, on the owner's computer:

```powershell
docker run --rm -v "${PWD}:/k" alpine sh -c "apk add -q age && age-keygen -o /k/backup.key"
```

- `backup.key` is the **private** key: keep it in two safe places, off the server. Without it, no
  backup can be opened.
- The `# public key: age1...` line inside it goes into `.env` as `BACKUP_AGE_RECIPIENT`; then run
  `docker compose up -d db-backup`.

Backups stay in the `db-backups` volume for `BACKUP_KEEP_DAYS` days. If the server's disk dies, they
die with it: copy them off the server regularly (they are encrypted, so any cloud storage is fine).

```powershell
docker compose exec db-backup ls -lh /backups
docker compose cp db-backup:/backups/db-YYYYMMDD-HHMM.dump.age .
```

## 4. Restore

```powershell
# on the computer that has the private key
docker run --rm -v "${PWD}:/k" alpine sh -c "apk add -q age && age -d -i /k/backup.key /k/db-YYYYMMDD-HHMM.dump.age > /k/backup.dump"
# on the server
docker compose cp backup.dump db:/tmp/backup.dump
docker compose exec db pg_restore -U app_owner -d app --clean --if-exists /tmp/backup.dump
docker compose exec db rm /tmp/backup.dump
```

Test a restore from time to time on a scratch database: a backup that was never restored is not a
guarantee.

## 5. Day-to-day checks on a small VM

```bash
free -h                  # memory: watch the "available" column
df -h /                  # disk
docker stats --no-stream # memory and CPU per container
```

`docker stats` only counts the containers; `free` counts the whole VM (OS, Docker, cloud agents).
If memory gets tight, lower `DB_MAX_CONNECTIONS` first.
