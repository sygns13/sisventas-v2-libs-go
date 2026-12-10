-- Apoyo de libs-go/eventos e idem (01-plataforma T6, ADR-015, R78, R84).

-- +goose Up

-- NOTIFY al confirmar una transacción que escribió en outbox: despierta al
-- relay (LISTEN sv_outbox) sin esperar el sondeo. Por sentencia, no por fila:
-- PostgreSQL además junta las notificaciones iguales de una transacción.
-- +goose StatementBegin
CREATE FUNCTION plataforma.notificar_outbox() RETURNS trigger
LANGUAGE plpgsql AS $fn$
BEGIN
  PERFORM pg_notify('sv_outbox', '');
  RETURN NULL;
END
$fn$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION plataforma.notificar_outbox() FROM PUBLIC;

CREATE TRIGGER outbox_notificar AFTER INSERT ON outbox
  FOR EACH STATEMENT EXECUTE FUNCTION plataforma.notificar_outbox();

-- Limpieza en el relay: outbox publicado hace más de 7 días (R78) y claves de
-- idempotencia de más de 24 h (R84). Sobre idempotencia el relay solo ve la
-- clave y la fecha, nunca la respuesta guardada.
-- +goose StatementBegin
DO $$
BEGIN
  EXECUTE format('GRANT DELETE ON outbox TO %I', current_database() || '_relay');
  EXECUTE format('GRANT SELECT (tenant_id, clave, creado_en), DELETE ON idempotencia TO %I',
                 current_database() || '_relay');
END
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
  EXECUTE format('REVOKE SELECT (tenant_id, clave, creado_en), DELETE ON idempotencia FROM %I',
                 current_database() || '_relay');
  EXECUTE format('REVOKE DELETE ON outbox FROM %I', current_database() || '_relay');
END
$$;
-- +goose StatementEnd
DROP TRIGGER outbox_notificar ON outbox;
DROP FUNCTION plataforma.notificar_outbox();
