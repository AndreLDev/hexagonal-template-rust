#!/bin/sh
# Backup diário do banco (formato custom do pg_dump, comprimido).
#
# Com BACKUP_AGE_RECIPIENT (chave PÚBLICA do age, "age1..."), o arquivo sai criptografado
# (.dump.age): quem invadir o servidor não consegue ler os backups, porque a chave que
# abre fica guardada FORA dele, com o dono. Sem a variável, sai sem criptografia (aviso).
#
# Restaurar: ver docs/OPERATIONS.md.
set -eu
set -o pipefail
KEEP="${BACKUP_KEEP_DAYS:-14}"
RECIPIENT="${BACKUP_AGE_RECIPIENT:-}"
umask 077

if [ -z "$RECIPIENT" ]; then
  echo "AVISO: BACKUP_AGE_RECIPIENT vazio: backups SEM criptografia. Veja docs/OPERATIONS.md." >&2
fi

while true; do
  stamp="$(date +%Y%m%d-%H%M)"
  if [ -n "$RECIPIENT" ]; then
    file="/backups/db-$stamp.dump.age"
    if pg_dump -Fc | age -r "$RECIPIENT" -o "$file.tmp"; then ok=1; else ok=0; fi
  else
    file="/backups/db-$stamp.dump"
    if pg_dump -Fc -f "$file.tmp"; then ok=1; else ok=0; fi
  fi
  if [ "$ok" = 1 ]; then
    mv "$file.tmp" "$file"
    echo "backup ok: $file ($(du -h "$file" | cut -f1))"
  else
    rm -f "$file.tmp"
    echo "backup FALHOU" >&2
  fi
  find /backups -name 'db-*.dump*' -mtime "+$KEEP" -delete
  sleep 86400
done
