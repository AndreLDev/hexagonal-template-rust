# Operação: deploy, backups e restauração

[English](OPERATIONS.md) | **Português**

Tudo roda numa VM com `docker compose`: Postgres, a API, Caddy (HTTPS automático) e um backup diário
criptografado. Parado, o conjunto usa cerca de 100 MB de RAM, então uma VM de 1 GB basta
(e2-micro do Google Cloud, por exemplo).

## 1. Primeiro deploy

1. **VM:** Ubuntu 24.04, portas 80 e 443 abertas no firewall da nuvem. Instale o Docker:
   `curl -fsSL https://get.docker.com | sudo sh`. Numa VM de 1 GB, crie 2 GB de swap.
2. **Código:** clone o repositório (com uma *deploy key* só leitura, se for privado). O servidor só
   usa o `docker-compose.yml`, a pasta `deploy/` e o `.env.example`; as imagens vêm prontas do GHCR.
3. **Imagens:** publicadas pelo CI a cada push na `main` (`ghcr.io/<dono>/template-api` e
   `template-backup`). Repositório privado: `docker login ghcr.io` com um token classic só com
   `read:packages`.
4. **`.env`:** `cp .env.example .env` e preencha. Gere cada segredo como o arquivo explica. Sem
   domínio ainda, `SITE_DOMAIN=<ip-com-traços>.sslip.io` já recebe certificado do Let's Encrypt.
5. **Subir:** `docker compose pull && docker compose up -d`. Confira:
   - `docker compose ps`: tudo `healthy`; o `migrate` saiu com código 0;
   - `docker compose logs migrate`: "usuário do banco com privilégio mínimo pronto" e "banco preparado";
   - `curl https://SITE_DOMAIN/health` → `{"status":"ok"}`.
6. **Atualizar:** `git pull && docker compose pull && docker compose up -d`.
   **Voltar de versão:** `IMAGE_TAG=sha-xxxxxxx` no `.env` e os mesmos comandos.

## 2. Por que a API não consegue apagar o banco

A API conecta como `template_app` (`DB_APP_USER`), preparado pelo contêiner `migrate`
(`crates/app/src/hardening.rs`). Esse usuário:

- não é superusuário e não cria bancos nem papéis;
- não cria, altera nem apaga tabelas, nem faz `TRUNCATE`;
- não altera nem apaga as tabelas de histórico (`APPEND_ONLY` no `hardening.rs`);
- não acessa a tabela de migrations;
- roda com `statement_timeout = 15s` e no máximo 40 conexões.

A senha do dono do banco (`POSTGRES_PASSWORD`) só existe nos contêineres `migrate` e `db-backup`,
nunca no processo que atende a internet.

## 3. Backups criptografados

O contêiner `db-backup` faz um `pg_dump` por dia. Com `BACKUP_AGE_RECIPIENT`, o arquivo sai
criptografado com o [age](https://age-encryption.org) usando uma chave **pública**: o servidor só
consegue trancar. A chave privada fica **fora do servidor**, então quem invadir não lê os backups.

Gere o par de chaves uma vez, no computador do dono:

```powershell
docker run --rm -v "${PWD}:/k" alpine sh -c "apk add -q age && age-keygen -o /k/backup.key"
```

- `backup.key` é a chave **privada**: guarde em dois lugares seguros, fora do servidor. Sem ela,
  nenhum backup abre.
- A linha `# public key: age1...` dentro dele vai para o `.env` como `BACKUP_AGE_RECIPIENT`; depois
  rode `docker compose up -d db-backup`.

Os backups ficam no volume `db-backups` por `BACKUP_KEEP_DAYS` dias. Se o disco do servidor morrer,
eles vão junto: copie para fora com frequência (estão criptografados, qualquer nuvem serve).

```powershell
docker compose exec db-backup ls -lh /backups
docker compose cp db-backup:/backups/db-AAAAMMDD-HHMM.dump.age .
```

## 4. Restaurar

```powershell
# no computador com a chave privada
docker run --rm -v "${PWD}:/k" alpine sh -c "apk add -q age && age -d -i /k/backup.key /k/db-AAAAMMDD-HHMM.dump.age > /k/backup.dump"
# no servidor
docker compose cp backup.dump db:/tmp/backup.dump
docker compose exec db pg_restore -U app_owner -d app --clean --if-exists /tmp/backup.dump
docker compose exec db rm /tmp/backup.dump
```

Teste a restauração de vez em quando, num banco de teste: backup que nunca foi restaurado não é
garantia.

## 5. Acompanhamento numa VM pequena

```bash
free -h                  # memória: olhe a coluna "available"
df -h /                  # disco
docker stats --no-stream # memória e CPU de cada contêiner
```

O `docker stats` conta só os contêineres; o `free` conta a VM inteira (sistema, Docker, agentes da
nuvem). Se a memória apertar, reduza primeiro o `DB_MAX_CONNECTIONS`.
