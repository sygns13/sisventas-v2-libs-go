package datos_test

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/sygns13/sisventas-v2-libs-go/datos"
	"github.com/sygns13/sisventas-v2-libs-go/tenant"
	"github.com/sygns13/sisventas-v2-libs-go/testkit"
)

var spans = tracetest.NewSpanRecorder()

func TestMain(m *testing.M) {
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)))
	os.Exit(m.Run())
}

var (
	migServicio = os.DirFS("testdata/migraciones")
	ctxA        = tenant.With(context.Background(), testkit.TenantA)
	ctxB        = tenant.With(context.Background(), testkit.TenantB)
)

// preparar crea una database migrada y un pool _app de UNA conexión: así
// cada transacción reutiliza la conexión de la anterior (caso del pool).
func preparar(t *testing.T) (*testkit.BD, *pgxpool.Pool) {
	t.Helper()
	bd := testkit.Postgres(t).BD(t)
	bd.Migrar(t, migServicio)
	return bd, testkit.Pool(t, bd.App+"&pool_max_conns=1")
}

func insertar(t *testing.T, ctx context.Context, pool *pgxpool.Pool, nombre string) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	tid, _ := tenant.From(ctx)
	err := datos.InTenantTx(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO productos (id, tenant_id, nombre) VALUES ($1, $2, $3)", id, tid, nombre)
		return err
	})
	if err != nil {
		t.Fatalf("insertar %s: %v", nombre, err)
	}
	return id
}

// enTenant ejecuta sql en una transacción del tenant de ctx y devuelve las
// filas afectadas.
func enTenant(ctx context.Context, pool *pgxpool.Pool, sql string, args ...any) (int64, error) {
	var n int64
	err := datos.InTenantTx(ctx, pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, sql, args...)
		n = tag.RowsAffected()
		return err
	})
	return n, err
}

func contar(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tabla string) int {
	t.Helper()
	var n int
	q := "SELECT count(*) FROM " + tabla
	var err error
	if _, ok := tenant.From(ctx); ok {
		err = datos.InTenantTx(ctx, pool, func(tx pgx.Tx) error { return tx.QueryRow(ctx, q).Scan(&n) })
	} else {
		err = pool.QueryRow(ctx, q).Scan(&n)
	}
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func sinPrivilegio(t *testing.T, err error, que string) {
	t.Helper()
	if !datos.EsCodigo(err, datos.CodigoSinPrivilegio) {
		t.Fatalf("%s: se esperaba 42501, err = %v", que, err)
	}
}

func TestInTenantTx_SinTenant(t *testing.T) {
	// No toca el pool: falla antes de abrir la transacción.
	err := datos.InTenantTx(context.Background(), nil, func(pgx.Tx) error {
		t.Fatal("fn no debe ejecutarse")
		return nil
	})
	if !errors.Is(err, datos.ErrSinTenant) {
		t.Fatalf("err = %v", err)
	}
}

// Terminado cuando (a): sin app.tenant_id se leen 0 filas y la escritura se
// rechaza, también en una conexión reutilizada del pool.
func TestRLS_SinTenant(t *testing.T) {
	bd, app := preparar(t)
	insertar(t, ctxA, app, "arroz")
	insertar(t, ctxB, app, "azúcar")
	_, err := enTenant(ctxA, app, "INSERT INTO idempotencia (tenant_id, clave, hash_req, respuesta, estado) VALUES ($1, 'k', '\\x00', '{}', 1)", testkit.TenantA)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Conexión reutilizada (app.tenant_id quedó en '') y conexión nueva.
	nuevo := testkit.Pool(t, bd.App)
	for _, pool := range []*pgxpool.Pool{app, nuevo} {
		for _, tabla := range []string{"productos", "outbox", "inbox", "idempotencia"} {
			if n := contar(t, ctx, pool, tabla); n != 0 {
				t.Fatalf("%s sin tenant: %d filas", tabla, n)
			}
		}
	}

	_, err = app.Exec(ctx, "INSERT INTO productos (id, tenant_id, nombre) VALUES ($1, $2, 'x')", uuid.Must(uuid.NewV7()), testkit.TenantA)
	sinPrivilegio(t, err, "INSERT productos sin tenant")
	_, err = app.Exec(ctx, "INSERT INTO outbox (id, tenant_id, subject, tipo, payload) VALUES ($1, $2, 's', 't', '{}')", uuid.Must(uuid.NewV7()), testkit.TenantA)
	sinPrivilegio(t, err, "INSERT outbox sin tenant")
	_, err = app.Exec(ctx, "INSERT INTO inbox (tenant_id, consumidor, event_id) VALUES ($1, 'c', $2)", testkit.TenantA, uuid.Must(uuid.NewV7()))
	sinPrivilegio(t, err, "INSERT inbox sin tenant")
	for _, sql := range []string{"UPDATE productos SET nombre = 'x'", "DELETE FROM productos", "DELETE FROM idempotencia"} {
		tag, err := app.Exec(ctx, sql)
		if err != nil || tag.RowsAffected() != 0 {
			t.Fatalf("%s sin tenant: filas=%d err=%v", sql, tag.RowsAffected(), err)
		}
	}
	if contar(t, ctxA, app, "productos") != 1 || contar(t, ctxB, app, "productos") != 1 || contar(t, ctxA, app, "idempotencia") != 1 {
		t.Fatal("los datos de los tenants cambiaron")
	}
}

// Terminado cuando (b): el tenant A no ve ni modifica filas del tenant B.
func TestRLS_AislamientoEntreTenants(t *testing.T) {
	_, app := preparar(t)
	idA := insertar(t, ctxA, app, "arroz")
	idB := insertar(t, ctxB, app, "azúcar")
	insertar(t, ctxB, app, "arroz") // la clave única incluye tenant_id (ADR-005 regla 5)

	var ids []uuid.UUID
	err := datos.InTenantTx(ctxA, app, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctxA, "SELECT id FROM productos")
		var err error
		ids, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err != nil || len(ids) != 1 || ids[0] != idA {
		t.Fatalf("A ve %v (err %v)", ids, err)
	}

	for _, c := range []struct{ sql string }{
		{"SELECT 1 FROM productos WHERE id = $1"},
		{"UPDATE productos SET nombre = 'hack' WHERE id = $1"},
		{"DELETE FROM productos WHERE id = $1"},
	} {
		n, err := enTenant(ctxA, app, c.sql, idB)
		if err != nil || n != 0 {
			t.Fatalf("A: %s → filas=%d err=%v", c.sql, n, err)
		}
	}
	_, err = enTenant(ctxA, app, "INSERT INTO productos (id, tenant_id, nombre) VALUES ($1, $2, 'intruso')", uuid.Must(uuid.NewV7()), testkit.TenantB)
	sinPrivilegio(t, err, "A inserta con tenant B")
	_, err = enTenant(ctxA, app, "UPDATE productos SET tenant_id = $1 WHERE id = $2", testkit.TenantB, idA)
	sinPrivilegio(t, err, "A mueve su fila a B")
	_, err = enTenant(ctxA, app, "INSERT INTO outbox (id, tenant_id, subject, tipo, payload) VALUES ($1, $2, 's', 't', '{}')", uuid.Must(uuid.NewV7()), testkit.TenantB)
	sinPrivilegio(t, err, "A encola un evento de B")

	var nombre string
	err = datos.InTenantTx(ctxB, app, func(tx pgx.Tx) error {
		return tx.QueryRow(ctxB, "SELECT nombre FROM productos WHERE id = $1", idB).Scan(&nombre)
	})
	if err != nil || nombre != "azúcar" || contar(t, ctxB, app, "productos") != 2 {
		t.Fatalf("B: nombre=%q err=%v", nombre, err)
	}
}

// Terminado cuando (c): el rol _app no puede ALTER TABLE (ni otro DDL, ni
// tocar el esquema interno de la plataforma).
func TestRolApp_SinDDL(t *testing.T) {
	_, app := preparar(t)
	ctx := context.Background()
	for _, sql := range []string{
		"ALTER TABLE productos ADD COLUMN x int",
		"ALTER TABLE productos DISABLE ROW LEVEL SECURITY",
		"ALTER TABLE productos NO FORCE ROW LEVEL SECURITY",
		"DROP POLICY tenant ON productos",
		"CREATE TABLE nueva (x int)",
		"DROP TABLE productos",
		"SELECT count(*) FROM plataforma.goose_db_version",
		"SELECT plataforma.habilitar_rls('productos')",
	} {
		_, err := app.Exec(ctx, sql)
		sinPrivilegio(t, err, sql)
	}
	var bypass bool
	if err := app.QueryRow(ctx, "SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&bypass); err != nil || bypass {
		t.Fatalf("bypassrls=%v err=%v", bypass, err)
	}
}

// ADR-005 regla 6 en las tablas de plataforma: el tenant B no ve ni modifica
// las filas de inbox e idempotencia del tenant A, ni escribe a su nombre.
func TestRLS_AislamientoTablasPlataforma(t *testing.T) {
	_, app := preparar(t)
	evento := uuid.Must(uuid.NewV7())
	for _, c := range []struct{ sql string }{
		{"INSERT INTO inbox (tenant_id, consumidor, event_id) VALUES ($1, 'c', '" + evento.String() + "')"},
		{"INSERT INTO idempotencia (tenant_id, clave, hash_req, respuesta, estado) VALUES ($1, 'k', '\\x00', '{}', 1)"},
	} {
		if _, err := enTenant(ctxA, app, c.sql, testkit.TenantA); err != nil {
			t.Fatalf("A: %s: %v", c.sql, err)
		}
	}

	for _, tabla := range []string{"inbox", "idempotencia"} {
		if n := contar(t, ctxB, app, tabla); n != 0 {
			t.Fatalf("B ve %d filas de A en %s", n, tabla)
		}
	}
	for _, sql := range []string{
		"SELECT 1 FROM inbox WHERE consumidor = 'c'",
		"UPDATE inbox SET procesado_en = now()",
		"DELETE FROM inbox",
		"SELECT 1 FROM idempotencia WHERE clave = 'k'",
		"UPDATE idempotencia SET estado = 2",
		"DELETE FROM idempotencia",
	} {
		n, err := enTenant(ctxB, app, sql)
		if err != nil || n != 0 {
			t.Fatalf("B: %s → filas=%d err=%v", sql, n, err)
		}
	}
	_, err := enTenant(ctxB, app, "INSERT INTO inbox (tenant_id, consumidor, event_id) VALUES ($1, 'c', $2)", testkit.TenantA, uuid.Must(uuid.NewV7()))
	sinPrivilegio(t, err, "B escribe inbox de A")
	_, err = enTenant(ctxB, app, "INSERT INTO idempotencia (tenant_id, clave, hash_req, respuesta, estado) VALUES ($1, 'k2', '\\x00', '{}', 1)", testkit.TenantA)
	sinPrivilegio(t, err, "B escribe idempotencia de A")

	var estado int
	err = datos.InTenantTx(ctxA, app, func(tx pgx.Tx) error {
		return tx.QueryRow(ctxA, "SELECT estado FROM idempotencia WHERE clave = 'k'").Scan(&estado)
	})
	if err != nil || estado != 1 || contar(t, ctxA, app, "inbox") != 1 || contar(t, ctxA, app, "idempotencia") != 1 {
		t.Fatalf("los datos de A cambiaron: estado=%d err=%v", estado, err)
	}
}

// El relay (BYPASSRLS) ve, marca y limpia el outbox de todos los tenants;
// de idempotencia solo ve clave y fecha (para la limpieza, R84).
func TestRolRelay_Privilegios(t *testing.T) {
	bd, app := preparar(t)
	for _, ctx := range []context.Context{ctxA, ctxB} {
		tid, _ := tenant.From(ctx)
		if _, err := enTenant(ctx, app, "INSERT INTO outbox (id, tenant_id, subject, tipo, payload) VALUES ($1, $2, 'sv.ping.registrado.v1', 'pe.sisventas.ping.PingRegistrado.v1', '{}')", uuid.Must(uuid.NewV7()), tid); err != nil {
			t.Fatal(err)
		}
	}
	relay := testkit.Pool(t, bd.Relay)
	ctx := context.Background()
	tag, err := relay.Exec(ctx, "UPDATE outbox SET publicado_en = now() WHERE publicado_en IS NULL")
	if err != nil || tag.RowsAffected() != 2 {
		t.Fatalf("relay marca %d (err %v)", tag.RowsAffected(), err)
	}
	for _, sql := range []string{
		"SELECT count(*) FROM productos",
		"SELECT respuesta FROM idempotencia",
		"SELECT hash_req FROM idempotencia",
		"UPDATE idempotencia SET estado = 1",
		"INSERT INTO idempotencia (tenant_id, clave, hash_req, respuesta, estado) VALUES (gen_random_uuid(), 'k', '\\x00', '{}', 0)",
		"SELECT count(*) FROM inbox",
		"DELETE FROM inbox",
		"INSERT INTO outbox (id, tenant_id, subject, tipo, payload) VALUES (gen_random_uuid(), gen_random_uuid(), 's', 't', '{}')",
		"ALTER TABLE outbox ADD COLUMN x int",
	} {
		_, err := relay.Exec(ctx, sql)
		sinPrivilegio(t, err, "relay: "+sql)
	}
	if _, err := enTenant(ctxA, app, "INSERT INTO idempotencia (tenant_id, clave, hash_req, respuesta, estado) VALUES ($1, 'k', '\\x00', '{}', 0)", testkit.TenantA); err != nil {
		t.Fatal(err)
	}
	for sql, want := range map[string]int64{
		"DELETE FROM idempotencia WHERE creado_en <= now()": 1,
		"DELETE FROM outbox WHERE publicado_en IS NOT NULL": 2,
	} {
		tag, err := relay.Exec(ctx, sql)
		if err != nil || tag.RowsAffected() != want {
			t.Fatalf("relay: %s → %d (err %v)", sql, tag.RowsAffected(), err)
		}
	}
}

func TestInTenantTx_FijaTenantYRollback(t *testing.T) {
	_, app := preparar(t)

	var visto string
	err := datos.InTenantTx(ctxA, app, func(tx pgx.Tx) error {
		return tx.QueryRow(ctxA, "SELECT current_setting('app.tenant_id')").Scan(&visto)
	})
	if err != nil || visto != testkit.TenantA.String() {
		t.Fatalf("app.tenant_id = %q (err %v)", visto, err)
	}
	// SET LOCAL: fuera de la transacción ya no está, pero la conexión queda
	// con '' (no NULL): por eso la política usa NULLIF.
	var tras *string
	if err := app.QueryRow(context.Background(), "SELECT current_setting('app.tenant_id', true)").Scan(&tras); err != nil || tras == nil || *tras != "" {
		t.Fatalf("tras la tx app.tenant_id = %v (err %v)", tras, err)
	}

	errFn := errors.New("falla de negocio")
	err = datos.InTenantTx(ctxA, app, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctxA, "INSERT INTO productos (id, tenant_id, nombre) VALUES ($1, $2, 'x')", uuid.Must(uuid.NewV7()), testkit.TenantA); err != nil {
			return err
		}
		return errFn
	})
	if !errors.Is(err, errFn) || contar(t, ctxA, app, "productos") != 0 {
		t.Fatalf("error: err=%v", err)
	}

	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("el pánico no se propagó")
			}
		}()
		_ = datos.InTenantTx(ctxA, app, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctxA, "INSERT INTO productos (id, tenant_id, nombre) VALUES ($1, $2, 'y')", uuid.Must(uuid.NewV7()), testkit.TenantA); err != nil {
				return err
			}
			panic("boom")
		})
	}()
	if contar(t, ctxA, app, "productos") != 0 {
		t.Fatal("el pánico no hizo rollback")
	}
	insertar(t, ctxA, app, "tras pánico") // el pool (1 conexión) sigue usable
}

// ADR-007: el deadline del contexto corta la consulta en curso.
func TestInTenantTx_Deadline(t *testing.T) {
	_, app := preparar(t)
	ctx, cancel := context.WithTimeout(ctxA, 300*time.Millisecond)
	defer cancel()
	inicio := time.Now()
	err := datos.InTenantTx(ctx, app, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT pg_sleep(10)")
		return err
	})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(inicio) > 3*time.Second {
		t.Fatalf("err=%v dur=%s", err, time.Since(inicio))
	}
	insertar(t, ctxA, app, "tras deadline")
}

func TestMigrate(t *testing.T) {
	pg := testkit.Postgres(t)
	bd := pg.BD(t)
	bd.Migrar(t, nil) // solo plataforma
	bd.Migrar(t, migServicio)
	bd.Migrar(t, migServicio) // idempotente

	owner := testkit.Pool(t, bd.Owner)
	ctx := context.Background()
	for tabla, want := range map[string]int64{"plataforma.goose_plataforma": 2, "plataforma.goose_db_version": 1} {
		var v int64
		if err := owner.QueryRow(ctx, "SELECT max(version_id) FROM "+tabla).Scan(&v); err != nil || v != want {
			t.Fatalf("%s: versión %d (err %v)", tabla, v, err)
		}
	}
	var rls, force bool
	if err := owner.QueryRow(ctx, "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = 'productos'::regclass").Scan(&rls, &force); err != nil || !rls || !force {
		t.Fatalf("RLS=%v FORCE=%v err=%v", rls, force, err)
	}
}

// Varias réplicas que arrancan a la vez migran la misma database sin errores.
func TestMigrate_Concurrente(t *testing.T) {
	pg := testkit.Postgres(t)
	for range 10 {
		bd := pg.BD(t)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		var wg sync.WaitGroup
		errs := make(chan error, 6)
		for range 6 {
			wg.Go(func() { errs <- datos.Migrate(ctx, bd.Owner, migServicio) })
		}
		wg.Wait()
		cancel()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("%s: %v", bd.Nombre, err)
			}
		}
	}
}

// ADR-007: Migrate respeta ctx mientras espera el candado de otra réplica.
func TestMigrate_EsperaCandadoConDeadline(t *testing.T) {
	bd := testkit.Postgres(t).BD(t)
	otra := testkit.Pool(t, bd.Owner)
	conn, err := otra.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(context.Background(), "SELECT pg_advisory_lock($1)", datos.CandadoMigrate); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	inicio := time.Now()
	err = datos.Migrate(ctx, bd.Owner, nil)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(inicio) > 3*time.Second {
		t.Fatalf("err=%v dur=%s", err, time.Since(inicio))
	}

	if _, err := conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", datos.CandadoMigrate); err != nil {
		t.Fatal(err)
	}
	bd.Migrar(t, migServicio) // liberado el candado, migra
}

func TestOpen(t *testing.T) {
	_, app := preparar(t)
	ctx := context.Background()

	var tz string
	if err := app.QueryRow(ctx, "SHOW timezone").Scan(&tz); err != nil || tz != "UTC" {
		t.Fatalf("timezone = %q (err %v)", tz, err)
	}
	if c := datos.Check(app); c.Name != "postgres" || c.Fn(ctx) != nil {
		t.Fatalf("check: %+v", c)
	}

	// Las consultas generan spans hijos del span de la petición, y un dato
	// personal en un parámetro no aparece en ellos.
	const dni = "45678912"
	spans.Reset()
	ctxSpan, padre := otel.Tracer("prueba").Start(ctxA, "peticion")
	insertar(t, ctxSpan, app, dni)
	padre.End()
	hijos := map[string]bool{}
	for _, s := range spans.Ended() {
		if s.Name() == "peticion" {
			continue
		}
		if s.SpanContext().TraceID() != padre.SpanContext().TraceID() {
			t.Fatalf("span %q fuera de la traza de la petición", s.Name())
		}
		if s.Parent().SpanID() == padre.SpanContext().SpanID() {
			hijos[s.Name()] = true
		}
	}
	for _, n := range []string{"BEGIN", "SELECT", "INSERT", "COMMIT"} { // SELECT = set_config
		if !hijos[n] {
			t.Fatalf("falta el span hijo %q; hijos: %v", n, hijos)
		}
	}
	for _, s := range spans.Ended() {
		for _, a := range s.Attributes() {
			if strings.Contains(a.Value.String(), dni) {
				t.Fatalf("span %q con parámetro: %s", s.Name(), a.Key)
			}
		}
	}
}

func TestOpen_Errores(t *testing.T) {
	bd := testkit.Postgres(t).BD(t)
	u, _ := url.Parse(bd.App)
	const clave = "clave-incorrecta-123"
	u.User = url.UserPassword(u.User.Username(), clave)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := datos.Open(ctx, u.String())
	if err == nil || strings.Contains(err.Error(), clave) {
		t.Fatalf("err = %v", err)
	}
	if _, err := datos.Open(ctx, "postgres://%zz"); err == nil {
		t.Fatal("DSN inválido aceptado")
	}
}
