-- Tabla de negocio de prueba: el efecto de cada evento consumido.
-- Sin clave única a propósito: un efecto duplicado se vería como dos filas.

-- +goose Up
CREATE TABLE efectos (
  tenant_id uuid NOT NULL,
  event_id  uuid NOT NULL,
  creado_en timestamptz NOT NULL DEFAULT clock_timestamp()
);
SELECT plataforma.habilitar_rls('efectos');

-- +goose Down
DROP TABLE efectos;
