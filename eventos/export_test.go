package eventos

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Limpiar ejecuta una vez la limpieza del relay (pruebas).
func Limpiar(ctx context.Context, pool *pgxpool.Pool, opt RelayOpts) error {
	r := &relay{pool: pool, opt: opt.conDefaults()}
	return r.limpiar(ctx)
}
