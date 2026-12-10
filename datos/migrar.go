package datos

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"log/slog"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

// Esquema interno de la plataforma: historial de migraciones y funciones de
// apoyo. El rol _app no tiene USAGE sobre él.
const Esquema = "plataforma"

const (
	tablaPlataforma = Esquema + ".goose_plataforma"
	tablaServicio   = Esquema + ".goose_db_version"
)

//go:embed migraciones/*.sql
var migracionesPlataforma embed.FS

// Migrate aplica las migraciones con el DSN del rol <svc>_owner:
//  1. las de plataforma, embebidas en libs-go (outbox, inbox, idempotencia y
//     la plantilla RLS plataforma.habilitar_rls), con historial en
//     plataforma.goose_plataforma;
//  2. las del servicio, archivos goose *.sql en la raíz de fsys (p. ej.
//     fs.Sub de un embed.FS), con historial en plataforma.goose_db_version.
//
// fsys nil aplica solo las de plataforma. Un candado de sesión (advisory
// lock) evita que dos réplicas migren a la vez. Respeta ctx.
func Migrate(ctx context.Context, dsn string, fsys fs.FS) error {
	cc, err := pgx.ParseConfig(dsn)
	if err != nil {
		return fmt.Errorf("datos: DSN inválido: %w", err)
	}
	ajustarConexion(cc)
	db := stdlib.OpenDB(*cc)
	defer func() { _ = db.Close() }()

	if _, err := db.ExecContext(ctx, "CREATE SCHEMA IF NOT EXISTS "+Esquema); err != nil {
		return fmt.Errorf("datos: crear esquema %s: %w", Esquema, err)
	}
	plat, err := fs.Sub(migracionesPlataforma, "migraciones")
	if err != nil {
		return err
	}
	if err := migrar(ctx, db, plat, tablaPlataforma); err != nil {
		return fmt.Errorf("datos: migraciones de plataforma: %w", err)
	}
	if fsys != nil {
		if err := migrar(ctx, db, fsys, tablaServicio); err != nil {
			return fmt.Errorf("datos: migraciones del servicio: %w", err)
		}
	}
	return nil
}

func migrar(ctx context.Context, db *sql.DB, fsys fs.FS, tabla string) error {
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return err
	}
	p, err := goose.NewProvider(goose.DialectPostgres, db, fsys,
		goose.WithTableName(tabla),
		goose.WithSessionLocker(locker),
		goose.WithDisableGlobalRegistry(true),
		goose.WithSlog(slog.Default()),
	)
	if err != nil {
		return err
	}
	_, err = p.Up(ctx)
	return err
}
