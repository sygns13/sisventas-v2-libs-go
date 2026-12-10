// Package datos da acceso a PostgreSQL con pgx: pool instrumentado con
// OpenTelemetry, transacciones por tenant con RLS (ADR-005) y migraciones
// goose embebidas.
//
// Roles (plataforma/postgres/init/10-databases.sh): el pool de la aplicación
// usa <svc>_app (sin DDL, sin BYPASSRLS); Migrate usa <svc>_owner; el relay
// del outbox usa <svc>_relay (BYPASSRLS; outbox y limpieza de idempotencia).
package datos

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/exaring/otelpgx"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sygns13/sisventas-v2-libs-go/httpx"
	"github.com/sygns13/sisventas-v2-libs-go/tenant"
)

const (
	// ConnectTimeout por defecto si el DSN no trae connect_timeout.
	ConnectTimeout = 5 * time.Second
	// pingTimeout de Open cuando ctx no trae deadline.
	pingTimeout = 10 * time.Second
)

// ErrSinTenant: InTenantTx sin tenant en el contexto. No se abre la
// transacción.
var ErrSinTenant = errors.New("datos: contexto sin tenant")

// Open crea el pool desde dsn y verifica la conexión. Las sesiones usan
// timezone UTC (ADR-012) y cada consulta genera un span OTel (sin parámetros:
// pueden llevar datos personales). Si ctx no trae deadline, la verificación
// se corta a los 10 s.
func Open(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("datos: DSN inválido: %w", err)
	}
	ajustarConexion(cfg.ConnConfig)
	cfg.ConnConfig.Tracer = otelpgx.NewTracer()

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("datos: crear pool: %w", err)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, pingTimeout)
		defer cancel()
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("datos: conectar: %w", err)
	}
	return pool, nil
}

// ajustarConexion fija timezone UTC y un connect_timeout por defecto.
func ajustarConexion(cc *pgx.ConnConfig) {
	cc.RuntimeParams["timezone"] = "UTC"
	if cc.ConnectTimeout == 0 {
		cc.ConnectTimeout = ConnectTimeout
	}
}

// Check es la verificación de BD para /health/ready (httpx.Config.Checks).
func Check(pool *pgxpool.Pool) httpx.Check {
	return httpx.Check{Name: "postgres", Fn: pool.Ping}
}

// InTenantTx ejecuta fn en una transacción con app.tenant_id fijado (SET
// LOCAL) al tenant del contexto (tenant.With), de modo que las políticas RLS
// solo dejan ver y escribir filas de ese tenant. Hace commit si fn devuelve
// nil y rollback si devuelve error o entra en pánico (el pánico se propaga).
// Sin tenant devuelve ErrSinTenant sin abrir la transacción. fn debe usar el
// ctx recibido: cancelarlo aborta la consulta en curso.
func InTenantTx(ctx context.Context, pool *pgxpool.Pool, fn func(tx pgx.Tx) error) error {
	id, ok := tenant.From(ctx)
	if !ok {
		return ErrSinTenant
	}
	return pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// SET LOCAL no acepta parámetros; set_config(..., true) es equivalente.
		if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", id.String()); err != nil {
			return fmt.Errorf("datos: fijar tenant: %w", err)
		}
		return fn(tx)
	})
}

// Códigos SQLSTATE útiles para clasificar errores.
const (
	CodigoSinPrivilegio = "42501" // insufficient_privilege (incluye violación de política RLS)
	CodigoUnico         = "23505" // unique_violation
)

// EsCodigo indica si err es un error de PostgreSQL con ese SQLSTATE.
func EsCodigo(err error, codigo string) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == codigo
}
