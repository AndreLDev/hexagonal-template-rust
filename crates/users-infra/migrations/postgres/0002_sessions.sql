-- Encerramento de sessões: JWT emitidos antes deste instante deixam de valer
-- (troca de senha, desativação, papel retirado).
ALTER TABLE users_user ADD COLUMN sessions_valid_after TIMESTAMPTZ;
