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

// Mensaje arma la notificación de un sobre (pruebas).
func Mensaje(n Notificacion, sobre []byte) (string, []byte, error) { return n.mensaje(sobre) }

// ValidarEspejo es la validación de RunRelay (pruebas).
func ValidarEspejo(e EspejoUI) error {
	_, err := e.porSubject()
	return err
}
