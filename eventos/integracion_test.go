package eventos_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/sygns13/sisventas-v2-libs-go/datos"
	"github.com/sygns13/sisventas-v2-libs-go/eventos"
	"github.com/sygns13/sisventas-v2-libs-go/tenant"
	"github.com/sygns13/sisventas-v2-libs-go/testkit"
)

var (
	spans  = tracetest.NewSpanRecorder()
	lector = sdkmetric.NewManualReader()
)

func TestMain(m *testing.M) {
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)))
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(lector)))
	os.Exit(m.Run())
}

var (
	migPrueba = os.DirFS("testdata/migraciones")
	ctxA      = tenant.With(context.Background(), testkit.TenantA)
	ctxB      = tenant.With(context.Background(), testkit.TenantB)
	nEntorno  atomic.Int64
)

// entorno: database migrada (con la tabla efectos), pools _app y _relay, y
// un contexto de eventos propio (stream y subjects que no comparte).
type entorno struct {
	bd       *testkit.BD
	app      *pgxpool.Pool
	relay    *pgxpool.Pool
	contexto string // t<N>
	stream   string // T<N>
	tipo     string // pe.sisventas.t<N>.Prueba.v1
	subject  string // sv.t<N>.prueba.v1
}

func nuevoEntorno(t *testing.T, js jetstream.JetStream) entorno {
	t.Helper()
	bd := testkit.Postgres(t).BD(t)
	bd.Migrar(t, migPrueba)
	n := nEntorno.Add(1)
	e := entorno{
		bd: bd, app: testkit.Pool(t, bd.App), relay: testkit.Pool(t, bd.Relay),
		contexto: fmt.Sprintf("t%d", n), stream: fmt.Sprintf("T%d", n),
		tipo: fmt.Sprintf("pe.sisventas.t%d.Prueba.v1", n), subject: fmt.Sprintf("sv.t%d.prueba.v1", n),
	}
	testkit.CrearStreams(t, js, e.contexto)
	return e
}

// encolar n eventos del tenant de ctx, de a 100 por transacción.
func (e entorno) encolar(t *testing.T, ctx context.Context, n int) []uuid.UUID {
	t.Helper()
	var ids []uuid.UUID
	for len(ids) < n {
		err := datos.InTenantTx(ctx, e.app, func(tx pgx.Tx) error {
			for i := 0; i < 100 && len(ids) < n; i++ {
				agregado := uuid.Must(uuid.NewV7())
				ev, err := eventos.Nuevo(e.tipo, agregado, 1, map[string]any{"n": len(ids), "pruebaId": agregado})
				if err != nil {
					return err
				}
				ev.ID = uuid.Must(uuid.NewV7())
				if err := eventos.Enqueue(ctx, tx, ev); err != nil {
					return err
				}
				ids = append(ids, ev.ID)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return ids
}

// efecto es el handler de prueba: una fila en efectos por evento.
func efecto(ctx context.Context, tx pgx.Tx, e eventos.Event) error {
	_, err := tx.Exec(ctx, "INSERT INTO efectos (tenant_id, event_id) VALUES ($1, $2)", e.TenantID, e.ID)
	return err
}

// contar filas y distintos event_id de efectos en el tenant de ctx.
func (e entorno) efectos(t *testing.T, ctx context.Context) (filas, distintos int) {
	t.Helper()
	err := datos.InTenantTx(ctx, e.app, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*), count(DISTINCT event_id) FROM efectos").Scan(&filas, &distintos)
	})
	if err != nil {
		t.Fatal(err)
	}
	return filas, distintos
}

func (e entorno) escalar(t *testing.T, pool *pgxpool.Pool, sql string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), sql).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

func (e entorno) pendientes(t *testing.T) int {
	return e.escalar(t, e.relay, "SELECT count(*) FROM outbox WHERE publicado_en IS NULL")
}

func (e entorno) spec(durable string) eventos.ConsumerSpec {
	return eventos.ConsumerSpec{Pool: e.app, Stream: e.stream, Durable: durable, Subjects: []string{e.subject}}
}

// correr lanza f en segundo plano hasta el final de la prueba y verifica que
// termine sin error al cancelar.
func correr(t *testing.T, f func(ctx context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	hecho := make(chan error, 1)
	go func() { hecho <- f(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-hecho:
			if err != nil {
				t.Errorf("terminó con error: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("no terminó al cancelar el contexto")
		}
	})
}

func esperar(t *testing.T, plazo time.Duration, que string, cond func() bool) {
	t.Helper()
	limite := time.Now().Add(plazo)
	for !cond() {
		if time.Now().After(limite) {
			t.Fatalf("plazo vencido esperando: %s", que)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func mensajesEnStream(t *testing.T, js jetstream.JetStream, stream string) uint64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := js.Stream(ctx, stream)
	if err != nil {
		t.Fatal(err)
	}
	info, err := s.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return info.State.Msgs
}

// Terminado cuando: con NATS detenido, 1.000 eventos encolados se publican
// todos al reiniciarlo, sin duplicados en el consumidor, y se notifican a la UI.
func TestOutbox_NATSDetenido(t *testing.T) {
	testkit.Postgres(t) // salta con -short antes de levantar NATS
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	srv, err := testkit.IniciarNATS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Terminar(context.Background()) })
	url, err := srv.URL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	nc, js, err := eventos.Connect("prueba-caos", eventos.Config{URL: url}, srv.Dialer())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	e := nuevoEntorno(t, js)

	notificados := e.notificados(t, nc)
	correr(t, func(ctx context.Context) error {
		return eventos.RunRelay(ctx, e.relay, js, eventos.RelayOpts{EsperaMax: time.Second, EspejoUI: e.espejo()})
	})
	correr(t, func(ctx context.Context) error { return eventos.Consume(ctx, js, e.spec("caos"), efecto) })

	// El circuito funciona antes del corte.
	e.encolar(t, ctxA, 1)
	esperar(t, 30*time.Second, "primer efecto", func() bool { n, _ := e.efectos(t, ctxA); return n == 1 })

	if err := srv.Detener(ctx); err != nil {
		t.Fatal(err)
	}
	chk, cancelChk := context.WithTimeout(ctx, time.Second)
	if err := eventos.Check(nc).Fn(chk); err == nil {
		t.Error("Check con NATS detenido debe fallar")
	}
	cancelChk()

	e.encolar(t, ctxA, 500)
	e.encolar(t, ctxB, 500)
	time.Sleep(3 * time.Second) // el relay intenta y falla
	if n := e.pendientes(t); n != 1000 {
		t.Fatalf("con NATS detenido quedan %d pendientes, se esperaban 1000", n)
	}

	if err := srv.Reanudar(ctx); err != nil {
		t.Fatal(err)
	}
	esperar(t, 2*time.Minute, "1.001 efectos", func() bool {
		a, _ := e.efectos(t, ctxA)
		b, _ := e.efectos(t, ctxB)
		return a == 501 && b == 500
	})
	time.Sleep(2 * time.Second) // por si llegara algún duplicado tardío
	for _, c := range []context.Context{ctxA, ctxB} {
		if filas, distintos := e.efectos(t, c); filas != distintos {
			t.Fatalf("efectos duplicados: %d filas, %d eventos", filas, distintos)
		}
	}
	if n := e.pendientes(t); n != 0 {
		t.Fatalf("quedan %d pendientes", n)
	}
	if n := mensajesEnStream(t, js, e.stream); n != 1001 {
		t.Fatalf("el stream tiene %d mensajes, se esperaban 1001", n)
	}
	if n := len(notificados()); n != 1001 {
		t.Errorf("%d notificaciones distintas a la UI, se esperaban 1001", n)
	}
	chk, cancelChk = context.WithTimeout(ctx, 2*time.Second)
	defer cancelChk()
	if err := eventos.Check(nc).Fn(chk); err != nil {
		t.Fatalf("Check tras reanudar: %v", err)
	}
}

// Terminado cuando: dos relays en paralelo no publican dos veces.
func TestRelay_DosEnParalelo(t *testing.T) {
	srv := testkit.NATS(t)
	nc, js := srv.Conectar(t)
	e := nuevoEntorno(t, js)

	// Cada publicación llega a un suscriptor core, incluso las que JetStream
	// descartaría como duplicadas: así se cuentan los envíos reales.
	var mu sync.Mutex
	vistos := map[string]int{}
	sub, err := nc.Subscribe(e.subject, func(m *nats.Msg) {
		mu.Lock()
		vistos[m.Header.Get(jetstream.MsgIDHeader)]++
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}

	ids := e.encolar(t, ctxA, 500)
	otro := testkit.Pool(t, e.bd.Relay)
	for _, p := range []*pgxpool.Pool{e.relay, otro} {
		correr(t, func(ctx context.Context) error {
			return eventos.RunRelay(ctx, p, js, eventos.RelayOpts{Lote: 50})
		})
	}
	var wg sync.WaitGroup
	var idsMu sync.Mutex
	for _, c := range []context.Context{ctxA, ctxB, ctxA, ctxB, ctxA} {
		wg.Go(func() {
			nuevos := e.encolar(t, c, 100)
			idsMu.Lock()
			ids = append(ids, nuevos...)
			idsMu.Unlock()
		})
	}
	wg.Wait()

	esperar(t, time.Minute, "1.000 publicados", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return e.pendientes(t) == 0 && len(vistos) == 1000
	})
	time.Sleep(time.Second)
	mu.Lock()
	defer mu.Unlock()
	for _, id := range ids {
		if vistos[id.String()] != 1 {
			t.Fatalf("evento %s publicado %d veces", id, vistos[id.String()])
		}
	}
	if len(vistos) != 1000 {
		t.Fatalf("%d publicaciones distintas", len(vistos))
	}
	if n := mensajesEnStream(t, js, e.stream); n != 1000 {
		t.Fatalf("el stream tiene %d mensajes", n)
	}
}

// Terminado cuando: un handler que falla siempre termina en la DLQ. También:
// error permanente, pánico y sobre sin tenantid (H-PLT-04).
func TestConsumidor_DLQ(t *testing.T) {
	srv := testkit.NATS(t)
	nc, js := srv.Conectar(t)

	casos := []struct {
		nombre   string
		handler  func(n *atomic.Int32) eventos.Handler
		intentos int32 // llamadas esperadas al handler
		motivo   string
		crudo    bool // publica un sobre sin tenantid, sin pasar por el outbox
	}{
		{"siempre falla", func(n *atomic.Int32) eventos.Handler {
			return func(context.Context, pgx.Tx, eventos.Event) error { n.Add(1); return errors.New("falla de prueba") }
		}, 3, "falla de prueba", false},
		{"permanente", func(n *atomic.Int32) eventos.Handler {
			return func(context.Context, pgx.Tx, eventos.Event) error {
				n.Add(1)
				return eventos.Permanente(errors.New("dato\nimposible"))
			}
		}, 1, "dato imposible", false},
		{"pánico", func(n *atomic.Int32) eventos.Handler {
			return func(context.Context, pgx.Tx, eventos.Event) error { n.Add(1); panic("boom") }
		}, 3, "pánico en el handler: boom", false},
		{"sin tenantid", func(n *atomic.Int32) eventos.Handler {
			return func(context.Context, pgx.Tx, eventos.Event) error { n.Add(1); return nil }
		}, 0, "tenantid vacío", true},
	}
	for i, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			e := nuevoEntorno(t, js)
			durable := fmt.Sprintf("dlq-%d-%s", i, e.contexto)
			dlq := make(chan *nats.Msg, 4)
			sub, err := nc.ChanSubscribe(eventos.SubjectDLQ(durable), dlq)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = sub.Unsubscribe() })

			var llamadas atomic.Int32
			spec := e.spec(durable)
			spec.MaxDeliver = 3
			spec.BackOff = []time.Duration{50 * time.Millisecond, 100 * time.Millisecond}
			correr(t, func(ctx context.Context) error { return eventos.Consume(ctx, js, spec, c.handler(&llamadas)) })

			var id uuid.UUID
			if c.crudo {
				id = uuid.Must(uuid.NewV7())
				sobre := fmt.Sprintf(`{"specversion":"1.0","id":%q,"source":"/sisventas/%s","type":%q,"subject":%q,`+
					`"time":"2026-12-10T10:00:00Z","datacontenttype":"application/json","correlationid":%q,`+
					`"traceparent":"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01","aggregateversion":1,"data":{}}`,
					id, e.contexto, e.tipo, uuid.Must(uuid.NewV7()), id)
				if _, err := js.Publish(context.Background(), e.subject, []byte(sobre)); err != nil {
					t.Fatal(err)
				}
			} else {
				id = e.encolar(t, ctxA, 1)[0]
				correr(t, func(ctx context.Context) error { return eventos.RunRelay(ctx, e.relay, js, eventos.RelayOpts{}) })
			}

			var m *nats.Msg
			select {
			case m = <-dlq:
			case <-time.After(30 * time.Second):
				t.Fatalf("no llegó a la DLQ (llamadas: %d)", llamadas.Load())
			}
			var ev struct{ ID uuid.UUID }
			if err := json.Unmarshal(m.Data, &ev); err != nil || ev.ID != id {
				t.Fatalf("mensaje en la DLQ: %s (err %v)", m.Data, err)
			}
			h := m.Header
			if h.Get(eventos.CabeceraDLQConsumidor) != durable || h.Get(eventos.CabeceraDLQSubject) != e.subject ||
				h.Get(eventos.CabeceraDLQStream) != e.stream || h.Get(eventos.CabeceraDLQSecuencia) == "0" {
				t.Fatalf("cabeceras: %v", h)
			}
			if motivo := h.Get(eventos.CabeceraDLQMotivo); !strings.Contains(motivo, c.motivo) {
				t.Fatalf("motivo %q, se esperaba %q", motivo, c.motivo)
			}
			if c.intentos > 0 && h.Get(eventos.CabeceraDLQEntregas) != strconv.Itoa(int(c.intentos)) {
				t.Fatalf("entregas %s", h.Get(eventos.CabeceraDLQEntregas))
			}
			time.Sleep(500 * time.Millisecond) // no debe haber más intentos tras la DLQ
			if llamadas.Load() != c.intentos {
				t.Fatalf("handler llamado %d veces, se esperaban %d", llamadas.Load(), c.intentos)
			}
			if n := e.escalar(t, e.app, "SELECT count(*) FROM inbox"); n != 0 {
				t.Fatalf("inbox con %d filas: el fallo debió deshacerse", n)
			}
			if n := contador(t, "sv.eventos.dlq", attribute.String("consumidor", durable), attribute.Bool("publicado", true)); n != 1 {
				t.Fatalf("métrica sv.eventos.dlq = %d", n)
			}
		})
	}
}

// R101: las series sv.eventos.dlq del consumidor (publicado=true y false)
// existen en 0 antes del primer evento a la DLQ: la alerta usa increase().
func TestConsumidor_DLQNaceEnCero(t *testing.T) {
	_, js := testkit.NATS(t).Conectar(t)
	e := nuevoEntorno(t, js)
	durable := "dlq-cero-" + e.contexto
	correr(t, func(ctx context.Context) error {
		return eventos.Consume(ctx, js, e.spec(durable), func(context.Context, pgx.Tx, eventos.Event) error { return nil })
	})
	cons := attribute.String("consumidor", durable)
	limite := time.Now().Add(10 * time.Second)
	for {
		sum, _ := metrica(t, "sv.eventos.dlq").(metricdata.Sum[int64])
		vistos := map[bool]int64{}
		for _, p := range sum.DataPoints {
			if v, ok := p.Attributes.Value(cons.Key); !ok || v != cons.Value {
				continue
			}
			if pub, ok := p.Attributes.Value("publicado"); ok {
				vistos[pub.AsBool()] = p.Value
			}
		}
		if len(vistos) == 2 {
			if vistos[true] != 0 || vistos[false] != 0 {
				t.Fatalf("sv.eventos.dlq = %v, se esperaba 0 en ambas series", vistos)
			}
			return
		}
		if time.Now().After(limite) {
			t.Fatalf("series sv.eventos.dlq del consumidor: %v; se esperaban publicado=true y false", vistos)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// metrica devuelve los datos de la métrica nombre (nil si no hay).
func metrica(t *testing.T, nombre string) metricdata.Aggregation {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := lector.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == nombre {
				return m.Data
			}
		}
	}
	return nil
}

// contador suma los puntos de un contador int64 que tengan los atributos dados.
func contador(t *testing.T, nombre string, attrs ...attribute.KeyValue) int64 {
	t.Helper()
	sum, _ := metrica(t, nombre).(metricdata.Sum[int64])
	var total int64
	for _, p := range sum.DataPoints {
		todos := true
		for _, a := range attrs {
			if v, ok := p.Attributes.Value(a.Key); !ok || v != a.Value {
				todos = false
			}
		}
		if todos {
			total += p.Value
		}
	}
	return total
}

// histograma devuelve los límites y la cuenta acumulada por bucket de un
// histograma float64 sin atributos (nil si aún no tiene datos).
func histograma(t *testing.T, nombre string) (limites []float64, cuentas []uint64) {
	t.Helper()
	h, ok := metrica(t, nombre).(metricdata.Histogram[float64])
	if !ok || len(h.DataPoints) == 0 {
		return nil, nil
	}
	if len(h.DataPoints) != 1 {
		t.Fatalf("histograma %s con %d puntos", nombre, len(h.DataPoints))
	}
	return h.DataPoints[0].Bounds, h.DataPoints[0].BucketCounts
}

// H-PLT-04: el mismo id recibido dos veces aplica el efecto una sola vez; el
// handler ve el tenant del evento (RLS) y el evento actual.
func TestConsumidor_IdempotenteYTenant(t *testing.T) {
	srv := testkit.NATS(t)
	_, js := srv.Conectar(t)
	e := nuevoEntorno(t, js)

	var vistos atomic.Int32
	correr(t, func(ctx context.Context) error {
		return eventos.Consume(ctx, js, e.spec("idem-"+e.contexto), func(ctx context.Context, tx pgx.Tx, ev eventos.Event) error {
			if tid, _ := tenant.From(ctx); tid != ev.TenantID {
				return eventos.Permanente(fmt.Errorf("tenant del ctx %s ≠ %s", tid, ev.TenantID))
			}
			if act, ok := eventos.Actual(ctx); !ok || act.ID != ev.ID {
				return eventos.Permanente(errors.New("Actual no devuelve el evento"))
			}
			vistos.Add(1)
			return efecto(ctx, tx, ev)
		})
	})

	ev := eventoValido(t)
	ev.Type, ev.Source, ev.TenantID = e.tipo, "/sisventas/"+e.contexto, testkit.TenantB
	sobre, _ := json.Marshal(ev)
	// Dos publicaciones con distinto Nats-Msg-Id: JetStream no las deduplica.
	for i := range 2 {
		if _, err := js.Publish(context.Background(), e.subject, sobre, jetstream.WithMsgID(fmt.Sprint(ev.ID, i))); err != nil {
			t.Fatal(err)
		}
	}
	esperar(t, 30*time.Second, "dos entregas procesadas", func() bool {
		return contador(t, "sv.eventos.procesados", attribute.String("consumidor", "idem-"+e.contexto)) == 2
	})
	if b, _ := e.efectos(t, ctxB); b != 1 || vistos.Load() != 1 {
		t.Fatalf("efectos en B: %d, handler: %d", b, vistos.Load())
	}
	if a, _ := e.efectos(t, ctxA); a != 0 {
		t.Fatalf("el efecto quedó en el tenant A: %d", a)
	}
}

// TrasCommit corre una sola vez aunque el commit falle y el evento se vuelva a
// entregar, y no corre si el handler devuelve error.
func TestConsumidor_TrasCommit(t *testing.T) {
	srv := testkit.NATS(t)
	_, js := srv.Conectar(t)
	e := nuevoEntorno(t, js)

	var entregas, corrio atomic.Int32
	spec := e.spec("tras-" + e.contexto)
	spec.BackOff = []time.Duration{10 * time.Millisecond}
	correr(t, func(ctx context.Context) error {
		return eventos.Consume(ctx, js, spec, func(ctx context.Context, tx pgx.Tx, ev eventos.Event) error {
			n := entregas.Add(1)
			eventos.TrasCommit(ctx, func() { corrio.Add(1) })
			if corrio.Load() != 0 {
				return eventos.Permanente(errors.New("corrió antes del commit"))
			}
			switch n {
			case 1:
				return errors.New("falla el handler")
			case 2: // el handler termina bien y el commit falla
				return tx.Conn().Close(ctx)
			}
			return efecto(ctx, tx, ev)
		})
	})

	ev := eventoValido(t)
	ev.Type, ev.Source, ev.TenantID = e.tipo, "/sisventas/"+e.contexto, testkit.TenantA
	sobre, _ := json.Marshal(ev)
	if _, err := js.Publish(context.Background(), e.subject, sobre); err != nil {
		t.Fatal(err)
	}
	esperar(t, 30*time.Second, "evento aplicado", func() bool {
		return contador(t, "sv.eventos.procesados", attribute.String("consumidor", spec.Durable), attribute.String("resultado", "ok")) == 1
	})
	if a, _ := e.efectos(t, ctxA); a != 1 || entregas.Load() != 3 || corrio.Load() != 1 {
		t.Fatalf("efectos %d, entregas %d, TrasCommit %d; se esperaban 1, 3 y 1", a, entregas.Load(), corrio.Load())
	}

	fuera := false
	eventos.TrasCommit(context.Background(), func() { fuera = true })
	if !fuera {
		t.Error("fuera de Consume debe correr en el acto")
	}
}

// Un handler que encola otro evento: causationid y correlationid encadenan y
// la traza es una sola desde la petición hasta el consumidor (H-PLT-06).
func TestConsumidor_CausaYTraza(t *testing.T) {
	srv := testkit.NATS(t)
	_, js := srv.Conectar(t)
	e := nuevoEntorno(t, js)
	tipoDerivado := fmt.Sprintf("pe.sisventas.%s.Derivado.v1", e.contexto)

	correr(t, func(ctx context.Context) error { return eventos.RunRelay(ctx, e.relay, js, eventos.RelayOpts{}) })
	correr(t, func(ctx context.Context) error {
		return eventos.Consume(ctx, js, e.spec("causa-"+e.contexto), func(ctx context.Context, tx pgx.Tx, ev eventos.Event) error {
			d, err := eventos.Nuevo(tipoDerivado, ev.Subject, 2, map[string]string{})
			if err != nil {
				return err
			}
			return eventos.Enqueue(ctx, tx, d)
		})
	})

	ctx, raiz := otel.Tracer("prueba").Start(ctxA, "peticion")
	origen := e.encolar(t, ctx, 1)[0]
	raiz.End()

	var payload []byte
	esperar(t, 30*time.Second, "evento derivado", func() bool {
		err := e.relay.QueryRow(context.Background(), "SELECT payload FROM outbox WHERE tipo = $1", tipoDerivado).Scan(&payload)
		return err == nil
	})
	var d eventos.Event
	if err := json.Unmarshal(payload, &d); err != nil {
		t.Fatal(err)
	}
	if d.CausationID != origen || d.CorrelationID != origen || d.TenantID != testkit.TenantA {
		t.Fatalf("derivado: causa %s, correlación %s, tenant %s; origen %s", d.CausationID, d.CorrelationID, d.TenantID, origen)
	}

	traza := raiz.SpanContext().TraceID()
	nombres := map[string]bool{}
	for _, s := range spans.Ended() {
		if s.SpanContext().TraceID() == traza {
			nombres[s.Name()] = true
		}
	}
	for _, n := range []string{e.subject + " create", e.subject + " publish", e.subject + " process"} {
		if !nombres[n] {
			t.Errorf("falta el tramo %q en la traza (tramos: %v)", n, nombres)
		}
	}
	if !trace.SpanContextFromContext(ctx).IsValid() {
		t.Fatal("contexto sin span")
	}
}

// PLT-NF3 / Terminado cuando: latencia p95 del outbox (COMMIT → handler) < 1 s
// (meta con LISTEN/NOTIFY: < 100 ms). Relay y consumidor con conexiones
// separadas, como recomienda eventos.Connect.
func TestOutbox_LatenciaP95(t *testing.T) {
	srv := testkit.NATS(t)
	_, js := srv.Conectar(t)
	_, jsConsumo := srv.Conectar(t)
	e := nuevoEntorno(t, js)

	var mu sync.Mutex
	recibido := map[uuid.UUID]time.Time{}
	correr(t, func(ctx context.Context) error { return eventos.RunRelay(ctx, e.relay, js, eventos.RelayOpts{}) })
	correr(t, func(ctx context.Context) error {
		return eventos.Consume(ctx, jsConsumo, e.spec("lat-"+e.contexto), func(ctx context.Context, tx pgx.Tx, ev eventos.Event) error {
			mu.Lock()
			recibido[ev.ID] = time.Now()
			mu.Unlock()
			return nil
		})
	})

	// Las demás pruebas también registran latencias: se mide la diferencia.
	_, antes := histograma(t, "sv.outbox.latencia")

	const n = 200
	confirmado := make(map[uuid.UUID]time.Time, n)
	for range n {
		id := e.encolar(t, ctxA, 1)[0]
		confirmado[id] = time.Now()
		time.Sleep(10 * time.Millisecond)
	}
	esperar(t, time.Minute, "200 recibidos", func() bool { mu.Lock(); defer mu.Unlock(); return len(recibido) == n })

	lat := make([]time.Duration, 0, n)
	mu.Lock()
	for id, c := range confirmado {
		lat = append(lat, recibido[id].Sub(c))
	}
	mu.Unlock()
	slices.Sort(lat)
	p50, p95, max := lat[n/2], lat[n*95/100], lat[n-1]
	t.Logf("latencia COMMIT → handler: p50 %s, p95 %s, máx %s", p50, p95, max)
	if p95 >= time.Second {
		t.Fatalf("p95 = %s ≥ 1 s", p95)
	}
	if p95 >= 100*time.Millisecond {
		t.Logf("aviso: p95 %s ≥ 100 ms (meta PLT-NF3 con LISTEN/NOTIFY)", p95)
	}

	// La métrica sv.outbox.latencia permite ver el mismo p95 < 1 s: tiene
	// buckets por debajo de 1 s (en segundos) y el 95 % cae en ellos.
	limites, despues := histograma(t, "sv.outbox.latencia")
	hastaUno := slices.Index(limites, 1)
	if hastaUno < 3 {
		t.Fatalf("buckets de sv.outbox.latencia sin detalle bajo 1 s: %v", limites)
	}
	var total, bajoUno uint64
	for i := range despues {
		d := despues[i]
		if i < len(antes) {
			d -= antes[i]
		}
		total += d
		if i <= hastaUno {
			bajoUno += d
		}
	}
	if total < n || bajoUno*100 < total*95 {
		t.Fatalf("sv.outbox.latencia: %d de %d publicaciones ≤ 1 s (límites %v)", bajoUno, total, limites)
	}
}

// Un subject que ningún stream captura no frena a los demás, aunque sus
// eventos sean los más antiguos y llenen el lote; cuando aparece su stream,
// se publican.
func TestRelay_SubjectSinStream(t *testing.T) {
	srv := testkit.NATS(t)
	_, js := srv.Conectar(t)
	e := nuevoEntorno(t, js)
	huerfano := e.contexto + "-huerfano" // sv.<ctx>-huerfano.> no lo captura sv.<ctx>.>
	tipoHuerfano := "pe.sisventas." + huerfano + ".Prueba.v1"

	err := datos.InTenantTx(ctxA, e.app, func(tx pgx.Tx) error {
		for range 120 {
			ev, err := eventos.Nuevo(tipoHuerfano, uuid.Must(uuid.NewV7()), 1, map[string]string{})
			if err != nil {
				return err
			}
			if err := eventos.Enqueue(ctxA, tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	e.encolar(t, ctxA, 10)
	antes := contador(t, "sv.outbox.errores", attribute.String("motivo", "sin_stream"))

	correr(t, func(ctx context.Context) error {
		return eventos.RunRelay(ctx, e.relay, js, eventos.RelayOpts{Lote: 50, ReintentoSinStream: 500 * time.Millisecond})
	})
	// El stream recibe los 10 antes del COMMIT que los marca: se esperan ambos.
	esperar(t, 30*time.Second, "10 publicados con 120 sin stream delante", func() bool {
		return mensajesEnStream(t, js, e.stream) == 10 && e.pendientes(t) == 120
	})
	if contador(t, "sv.outbox.errores", attribute.String("motivo", "sin_stream")) <= antes {
		t.Fatal("sv.outbox.errores{motivo=sin_stream} no aumentó")
	}

	testkit.CrearStreams(t, js, huerfano)
	esperar(t, 30*time.Second, "los 120 tras crear su stream", func() bool { return e.pendientes(t) == 0 })
	if n := mensajesEnStream(t, js, strings.ToUpper(huerfano)); n != 120 {
		t.Fatalf("stream %s: %d mensajes", strings.ToUpper(huerfano), n)
	}
}

// Si la DLQ no acepta el mensaje en ninguna entrega, en la última que permite
// JetStream el fallo se cuenta en sv.eventos.dlq{publicado=false} (alerta).
func TestConsumidor_DLQNoDisponible(t *testing.T) {
	testkit.Postgres(t) // salta con -short antes de levantar NATS
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	srv, err := testkit.IniciarNATS(ctx) // propio: se le borra el stream DLQ
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Terminar(context.Background()) })
	_, js := srv.Conectar(t)
	e := nuevoEntorno(t, js)
	if err := js.DeleteStream(ctx, "DLQ"); err != nil {
		t.Fatal(err)
	}

	durable := "sin-dlq-" + e.contexto
	var llamadas atomic.Int32
	spec := e.spec(durable)
	spec.MaxDeliver = 2
	spec.BackOff = []time.Duration{50 * time.Millisecond}
	correr(t, func(ctx context.Context) error {
		return eventos.Consume(ctx, js, spec, func(context.Context, pgx.Tx, eventos.Event) error {
			llamadas.Add(1)
			return errors.New("falla de prueba")
		})
	})
	e.encolar(t, ctxA, 1)
	correr(t, func(ctx context.Context) error { return eventos.RunRelay(ctx, e.relay, js, eventos.RelayOpts{}) })

	perdido := func() int64 {
		return contador(t, "sv.eventos.dlq", attribute.String("consumidor", durable), attribute.Bool("publicado", false))
	}
	esperar(t, time.Minute, "dlq fallida contada", func() bool { return perdido() == 1 })
	time.Sleep(500 * time.Millisecond) // JetStream no debe volver a entregarlo
	if n := llamadas.Load(); n != 5 {  // MaxDeliver 2 + 3 entregas extra
		t.Fatalf("handler llamado %d veces, se esperaban 5", n)
	}
	if perdido() != 1 || contador(t, "sv.eventos.procesados", attribute.String("consumidor", durable),
		attribute.String("resultado", "dlq_fallida")) != 1 {
		t.Fatal("métricas de la DLQ fallida")
	}
}

// R78 y R84: el relay borra el outbox publicado hace más de 7 días y las
// claves de idempotencia de más de 24 h; no toca lo demás.
func TestRelay_Limpieza(t *testing.T) {
	srv := testkit.NATS(t)
	_, js := srv.Conectar(t)
	e := nuevoEntorno(t, js)
	ctx := context.Background()

	ids := e.encolar(t, ctxA, 4)
	if _, err := e.relay.Exec(ctx, `UPDATE outbox SET publicado_en = now() - interval '8 days' WHERE id = ANY($1)`, ids[:2]); err != nil {
		t.Fatal(err)
	}
	if _, err := e.relay.Exec(ctx, `UPDATE outbox SET publicado_en = now() - interval '6 days' WHERE id = $1`, ids[2]); err != nil {
		t.Fatal(err)
	}
	err := datos.InTenantTx(ctxA, e.app, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctxA, `INSERT INTO idempotencia (tenant_id, clave, hash_req, respuesta, estado, creado_en) VALUES
			($1, 'vieja-1', '\x00', '{}', 201, now() - interval '25 hours'),
			($1, 'vieja-2', '\x00', '{}', 0,   now() - interval '25 hours'),
			($1, 'nueva',   '\x00', '{}', 201, now() - interval '23 hours')`, testkit.TenantA)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := eventos.Limpiar(ctx, e.relay, eventos.RelayOpts{}); err != nil {
		t.Fatal(err)
	}
	var quedan []uuid.UUID
	rows, _ := e.relay.Query(ctx, "SELECT id FROM outbox ORDER BY creado_en, id")
	quedan, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(quedan) != 2 || quedan[0] != ids[2] || quedan[1] != ids[3] {
		t.Fatalf("outbox tras limpiar: %v (err %v)", quedan, err)
	}
	var claves []string
	err = datos.InTenantTx(ctxA, e.app, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctxA, "SELECT clave FROM idempotencia")
		claves, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil || len(claves) != 1 || claves[0] != "nueva" {
		t.Fatalf("idempotencia tras limpiar: %v (err %v)", claves, err)
	}
}

// EnqueueLote escribe todos los eventos en orden, o ninguno si uno es inválido.
func TestEnqueueLote(t *testing.T) {
	srv := testkit.NATS(t)
	_, js := srv.Conectar(t)
	e := nuevoEntorno(t, js)
	enq := func(evs []eventos.Event) error {
		return datos.InTenantTx(ctxA, e.app, func(tx pgx.Tx) error { return eventos.EnqueueLote(ctxA, tx, evs) })
	}
	filas := func() (out []eventos.Event) {
		t.Helper()
		rows, err := e.relay.Query(context.Background(), "SELECT payload FROM outbox WHERE tenant_id = $1 ORDER BY creado_en, id", testkit.TenantA)
		if err != nil {
			t.Fatal(err)
		}
		var payload []byte
		if _, err := pgx.ForEachRow(rows, []any{&payload}, func() error {
			var ev eventos.Event
			err := json.Unmarshal(payload, &ev)
			out = append(out, ev)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}

	if err := enq(nil); err != nil {
		t.Fatal(err)
	}
	var evs []eventos.Event
	for i := range 50 {
		ev, err := eventos.Nuevo(e.tipo, uuid.Must(uuid.NewV7()), int64(i+1), map[string]int{"n": i})
		if err != nil {
			t.Fatal(err)
		}
		evs = append(evs, ev)
	}
	malos := slices.Clone(evs)
	malos[49].AggregateVersion = 0
	ajeno := slices.Clone(evs)
	ajeno[49].TenantID = testkit.TenantB
	for nombre, lote := range map[string][]eventos.Event{"versión 0": malos, "otro tenant": ajeno} {
		if err := enq(lote); !errors.Is(err, eventos.ErrSobreInvalido) {
			t.Fatalf("%s: %v", nombre, err)
		}
	}
	// Un fallo de la BD a mitad del lote (id repetido) también deshace todo.
	repetidos := slices.Clone(evs)
	repetidos[0].ID = uuid.Must(uuid.NewV7())
	repetidos[30].ID = repetidos[0].ID
	if err := enq(repetidos); !datos.EsCodigo(err, datos.CodigoUnico) {
		t.Fatalf("id repetido: %v", err)
	}
	if n := len(filas()); n != 0 {
		t.Fatalf("%d filas tras lotes rechazados", n)
	}

	if err := enq(evs); err != nil {
		t.Fatal(err)
	}
	guardados := filas()
	if len(guardados) != len(evs) {
		t.Fatalf("%d filas", len(guardados))
	}
	ids := map[uuid.UUID]bool{}
	for i, g := range guardados {
		if g.Subject != evs[i].Subject || g.AggregateVersion != int64(i+1) || g.TenantID != testkit.TenantA ||
			g.CorrelationID != g.ID || g.TraceParent == "" {
			t.Fatalf("evento %d: %+v", i, g)
		}
		ids[g.ID] = true
	}
	if len(ids) != len(evs) || evs[0].ID != uuid.Nil {
		t.Fatalf("%d ids distintos; el llamador no debe ver cambios: %s", len(ids), evs[0].ID)
	}
}

// Enqueue valida el sobre y escribe la fila con el tenant del contexto.
func TestEnqueue(t *testing.T) {
	srv := testkit.NATS(t)
	_, js := srv.Conectar(t)
	e := nuevoEntorno(t, js)

	enq := func(ctx context.Context, ev eventos.Event) error {
		return datos.InTenantTx(ctx, e.app, func(tx pgx.Tx) error { return eventos.Enqueue(ctx, tx, ev) })
	}
	ev, _ := eventos.Nuevo(e.tipo, uuid.Must(uuid.NewV7()), 3, map[string]string{"a": "b"})
	otro := ev
	otro.TenantID = testkit.TenantB
	if err := enq(ctxA, otro); !errors.Is(err, eventos.ErrSobreInvalido) {
		t.Fatalf("tenantid de otro tenant: %v", err)
	}
	malo := ev
	malo.AggregateVersion = 0
	if err := enq(ctxA, malo); !errors.Is(err, eventos.ErrSobreInvalido) {
		t.Fatalf("aggregateversion 0: %v", err)
	}
	if err := enq(ctxA, ev); err != nil {
		t.Fatal(err)
	}

	var subject, tipo, traza string
	var tid uuid.UUID
	var payload []byte
	if err := e.relay.QueryRow(context.Background(), "SELECT tenant_id, subject, tipo, trace_context, payload FROM outbox").
		Scan(&tid, &subject, &tipo, &traza, &payload); err != nil {
		t.Fatal(err)
	}
	var guardado eventos.Event
	if err := json.Unmarshal(payload, &guardado); err != nil {
		t.Fatal(err)
	}
	if tid != testkit.TenantA || subject != e.subject || tipo != e.tipo || traza != guardado.TraceParent ||
		guardado.Source != "/sisventas/"+e.contexto || guardado.ID.Version() != 7 || guardado.CorrelationID != guardado.ID ||
		guardado.AggregateVersion != 3 {
		t.Fatalf("fila: tenant %s, %s, %s, %s; sobre %+v", tid, subject, tipo, traza, guardado)
	}
}
