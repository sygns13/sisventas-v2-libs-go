-- Tabla de negocio de prueba con la plantilla RLS de la plataforma.
-- +goose Up
CREATE TABLE productos (
  id        uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  nombre    text NOT NULL,
  UNIQUE (tenant_id, nombre)
);
SELECT plataforma.habilitar_rls('productos');

-- +goose Down
DROP TABLE productos;
