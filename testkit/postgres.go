// Package testkit da apoyo a las pruebas de integración de los servicios:
// PostgreSQL en Testcontainers con los roles de la plataforma y dos tenants
// sintéticos, y NATS con JetStream (nats.go). Tokens de prueba: 02 T5.
package testkit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/sygns13/sisventas-v2-libs-go/datos"
)

// ImagenPostgres es la de SV_IMG_POSTGRES en plataforma/versions.env. La
// variable de entorno SV_IMG_POSTGRES la sobrescribe.
const ImagenPostgres = "postgres:18.7-trixie"

// Tenants sintéticos para las pruebas de aislamiento (ADR-005 regla 6).
var (
	TenantA = uuid.MustParse("0193a1c0-0000-7000-8000-00000000000a")
	TenantB = uuid.MustParse("0193a1c0-0000-7000-8000-00000000000b")
)

// Contenedor es una instancia de PostgreSQL en Testcontainers.
type Contenedor struct {
	c      *tcpostgres.PostgresContainer
	host   string
	puerto string
	pass   string // superusuario postgres; aleatoria
	n      atomic.Int64
}

// BD es una database con los roles de la plataforma, como los crea
// plataforma/postgres/init/10-databases.sh: <nombre>_owner (dueño, DDL),
// <nombre>_app (DML, NOBYPASSRLS) y <nombre>_relay (BYPASSRLS, sin
// privilegios salvo los que dé la migración 00001 sobre outbox).
type BD struct {
	Nombre string
	Owner  string // DSN de <nombre>_owner
	App    string // DSN de <nombre>_app
	Relay  string // DSN de <nombre>_relay
	// Plataforma: DSN de <nombre>_plataforma (BYPASSRLS, solo CLI de
	// plataforma; plataforma/postgres/init/20-roles-plataforma.sh). Vacío
	// salvo con BDConPlataforma.
	Plataforma string
}

// IniciarPostgres levanta un contenedor PostgreSQL. Terminar lo elimina; si
// el proceso muere antes, lo elimina Ryuk.
func IniciarPostgres(ctx context.Context) (*Contenedor, error) {
	img := os.Getenv("SV_IMG_POSTGRES")
	if img == "" {
		img = ImagenPostgres
	}
	pass := aleatorio()
	c, err := tcpostgres.Run(ctx, img,
		tcpostgres.WithDatabase("postgres"),
		tcpostgres.WithUsername("postgres"),
		tcpostgres.WithPassword(pass),
		tcpostgres.BasicWaitStrategies(),
	)
	if err != nil {
		if c != nil {
			_ = c.Terminate(context.WithoutCancel(ctx))
		}
		return nil, fmt.Errorf("testkit: iniciar postgres: %w", err)
	}
	host, err := c.Host(ctx)
	if err != nil {
		_ = c.Terminate(context.WithoutCancel(ctx))
		return nil, err
	}
	p, err := c.MappedPort(ctx, "5432/tcp")
	if err != nil {
		_ = c.Terminate(context.WithoutCancel(ctx))
		return nil, err
	}
	return &Contenedor{c: c, host: host, puerto: p.Port(), pass: pass}, nil
}

// Terminar elimina el contenedor.
func (c *Contenedor) Terminar(ctx context.Context) error { return c.c.Terminate(ctx) }

func (c *Contenedor) dsn(usuario, pass, bd string) string {
	u := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(usuario, pass),
		Host:     net.JoinHostPort(c.host, c.puerto),
		Path:     "/" + bd,
		RawQuery: "sslmode=disable",
	}
	return u.String()
}

// NuevaBD crea una database con sus tres roles. nombre debe ser un
// identificador simple (minúsculas, dígitos, _).
func (c *Contenedor) NuevaBD(ctx context.Context, nombre string) (*BD, error) {
	su := func(bd string, sentencias ...string) error {
		conn, err := pgx.Connect(ctx, c.dsn("postgres", c.pass, bd))
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
		for _, s := range sentencias {
			if _, err := conn.Exec(ctx, s); err != nil {
				return fmt.Errorf("%s: %w", s, err)
			}
		}
		return nil
	}
	id := func(s string) string { return pgx.Identifier{s}.Sanitize() }
	db, owner, app, relay := id(nombre), id(nombre+"_owner"), id(nombre+"_app"), id(nombre+"_relay")
	pwOwner, pwApp, pwRelay := aleatorio(), aleatorio(), aleatorio() // hex: no requieren escape

	// Mismas sentencias que plataforma/postgres/init/10-databases.sh.
	if err := su("postgres",
		"CREATE ROLE "+owner+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+pwOwner+"'",
		"CREATE ROLE "+app+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD '"+pwApp+"'",
		"CREATE ROLE "+relay+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS NOINHERIT PASSWORD '"+pwRelay+"'",
		"CREATE DATABASE "+db+" OWNER "+owner+" ENCODING 'UTF8' TEMPLATE template0",
		"REVOKE ALL ON DATABASE "+db+" FROM PUBLIC",
		"GRANT CONNECT ON DATABASE "+db+" TO "+app+", "+relay,
	); err != nil {
		return nil, fmt.Errorf("testkit: crear database %s: %w", nombre, err)
	}
	if err := su(nombre,
		"ALTER SCHEMA public OWNER TO "+owner,
		"REVOKE ALL ON SCHEMA public FROM PUBLIC",
		"GRANT USAGE ON SCHEMA public TO "+app+", "+relay,
		"ALTER DEFAULT PRIVILEGES FOR ROLE "+owner+" IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO "+app,
		"ALTER DEFAULT PRIVILEGES FOR ROLE "+owner+" IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO "+app,
		"ALTER DEFAULT PRIVILEGES FOR ROLE "+owner+" IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO "+app,
	); err != nil {
		return nil, fmt.Errorf("testkit: privilegios de %s: %w", nombre, err)
	}
	return &BD{
		Nombre: nombre,
		Owner:  c.dsn(nombre+"_owner", pwOwner, nombre),
		App:    c.dsn(nombre+"_app", pwApp, nombre),
		Relay:  c.dsn(nombre+"_relay", pwRelay, nombre),
	}, nil
}

var (
	compartido     *Contenedor
	compartidoErr  error
	compartidoOnce sync.Once
)

// Postgres devuelve el contenedor compartido por el binario de pruebas (se
// inicia una vez; Ryuk lo elimina al terminar el proceso). Con -short salta
// la prueba.
func Postgres(t testing.TB) *Contenedor {
	t.Helper()
	if testing.Short() {
		t.Skip("integración con Testcontainers: se omite con -short")
	}
	compartidoOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		compartido, compartidoErr = IniciarPostgres(ctx)
	})
	if compartidoErr != nil {
		t.Fatal(compartidoErr)
	}
	return compartido
}

// BD crea una database nueva (nombre único) con sus roles para la prueba.
func (c *Contenedor) BD(t testing.TB) *BD {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bd, err := c.NuevaBD(ctx, fmt.Sprintf("prueba_%d", c.n.Add(1)))
	if err != nil {
		t.Fatal(err)
	}
	return bd
}

// BDConPlataforma es BD más el rol <nombre>_plataforma, como lo crea
// plataforma/postgres/init/20-roles-plataforma.sh para los servicios con CLI
// de plataforma (p. ej. organizacion/orgctl): LOGIN, BYPASSRLS, NOINHERIT,
// CONNECT y USAGE sobre public, sin otros privilegios (los concede la
// migración del servicio). Crearlo antes de Migrar.
func (c *Contenedor) BDConPlataforma(t testing.TB) *BD {
	t.Helper()
	bd := c.BD(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rol, pw := bd.Nombre+"_plataforma", aleatorio()
	id := pgx.Identifier{rol}.Sanitize()
	for _, paso := range []struct{ bd, sql string }{
		{"postgres", "CREATE ROLE " + id + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS NOINHERIT PASSWORD '" + pw + "'"},
		{"postgres", "GRANT CONNECT ON DATABASE " + pgx.Identifier{bd.Nombre}.Sanitize() + " TO " + id},
		{bd.Nombre, "GRANT USAGE ON SCHEMA public TO " + id},
	} {
		if err := c.superusuario(ctx, paso.bd, paso.sql); err != nil {
			t.Fatalf("testkit: rol %s: %v", rol, err)
		}
	}
	bd.Plataforma = c.dsn(rol, pw, bd.Nombre)
	return bd
}

func (c *Contenedor) superusuario(ctx context.Context, bd, sentencia string) error {
	conn, err := pgx.Connect(ctx, c.dsn("postgres", c.pass, bd))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	_, err = conn.Exec(ctx, sentencia)
	return err
}

// Migrar aplica datos.Migrate con el rol owner (fsys nil: solo plataforma).
func (b *BD) Migrar(t testing.TB, fsys fs.FS) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := datos.Migrate(ctx, b.Owner, fsys); err != nil {
		t.Fatal(err)
	}
}

// Pool abre un pool con datos.Open y lo cierra al terminar la prueba.
func Pool(t testing.TB, dsn string) *pgxpool.Pool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p, err := datos.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func aleatorio() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
