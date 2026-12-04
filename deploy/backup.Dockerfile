# Backup do banco: cliente do Postgres (mesma versão do servidor) + age para criptografar.
FROM postgres:17-alpine
RUN apk add --no-cache age
COPY backup.sh /backup.sh
ENTRYPOINT ["/bin/sh", "/backup.sh"]
