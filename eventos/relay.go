package eventos

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/sygns13/sisventas-v2-libs-go/idem"
)

// RelayOpts configura RunRelay. Los valores cero toman el default.
type RelayOpts struct {
	Lote        int           // filas por lote (100)
	Sondeo      time.Duration // red de seguridad si se pierde un NOTIFY (1 s)
	TimeoutLote time.Duration // deadline de cada lote: leer, publicar y marcar (10 s)
	EsperaMax   time.Duration // espera máxima entre reintentos si NATS o la BD fallan (5 s)
	// ReintentoSinStream: un subject que ningún stream captura se aparta
	// este tiempo (30 s) para no frenar a los demás; sus eventos esperan.
	ReintentoSinStream time.Duration

	Retencion         time.Duration // outbox publicado que se borra (7 días, R78)
	IntervaloLimpieza time.Duration // cada cuánto se limpia (1 h)
	// Las claves de idempotencia se borran al vencer idem.TTL (R84).

	// EspejoUI: eventos que además se notifican a las suscripciones GraphQL,
	// después del PubAck (13-graphql-lectura design §3). nil = ninguno.
	EspejoUI EspejoUI

	Logger *slog.Logger // nil = slog.Default()
}

func (o RelayOpts) conDefaults() RelayOpts {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	if o.Lote <= 0 {
		o.Lote = 100
	}
	def(&o.Sondeo, time.Second)
	def(&o.TimeoutLote, 10*time.Second)
	def(&o.EsperaMax, 5*time.Second)
	def(&o.ReintentoSinStream, 30*time.Second)
	def(&o.Retencion, 7*24*time.Hour)
	def(&o.IntervaloLimpieza, time.Hour)
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	o.Logger = o.Logger.With(slog.String("componente", "relay"))
	return o
}

// RunRelay publica en JetStream los eventos pendientes del outbox hasta que
// ctx termine; entonces devuelve nil. pool debe ser del rol <svc>_relay
// (BYPASSRLS: publica los eventos de todos los tenants).
//
// Lo despierta el NOTIFY del outbox (LISTEN en una conexión propia) y, como
// red de seguridad, un sondeo. Cada lote toma filas con FOR UPDATE SKIP LOCKED
// (varios relays en paralelo no publican la misma fila), publica en orden con
// Nats-Msg-Id = id y espera el PubAck antes de marcar publicado_en. Si NATS
// no está, los eventos quedan en el outbox y se reintenta con espera
// creciente. Un subject que ningún stream captura se aparta
// ReintentoSinStream sin frenar a los demás. Los eventos de opt.EspejoUI se
// notifican además en core NATS. También limpia el outbox publicado y las
// claves de idempotencia vencidas (R78, R84).
func RunRelay(ctx context.Context, pool *pgxpool.Pool, js jetstream.JetStream, opt RelayOpts) error {
	if pool == nil || js == nil {
		return errors.New("eventos: RunRelay sin pool o sin JetStream")
	}
	espejo, err := opt.EspejoUI.porSubject()
	if err != nil {
		return err
	}
	r := &relay{pool: pool, js: js, opt: opt.conDefaults(), espejo: espejo, sinStream: map[string]time.Time{}}
	despertar := make(chan struct{}, 1)

	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	wg.Go(func() { r.escuchar(ctx, despertar) })
	wg.Go(func() { r.limpiarPeriodicamente(ctx) })

	sondeo := time.NewTicker(r.opt.Sondeo)
	defer sondeo.Stop()
	fallos := 0
	for {
		err := r.drenar(ctx)
		if ctx.Err() != nil {
			return nil
		}
		espera := time.Duration(0)
		if err != nil {
			fallos++
			mErroresRelay.Add(ctx, 1, metric.WithAttributes(attribute.String("motivo", "lote")))
			if fallos == 1 || fallos%12 == 0 {
				r.opt.Logger.WarnContext(ctx, "no se pudo publicar el outbox; se reintenta",
					slog.Int("fallos", fallos), slog.Any("error", err))
			}
			espera = esperaCreciente(fallos, r.opt.EsperaMax)
		} else if fallos > 0 {
			r.opt.Logger.InfoContext(ctx, "outbox publicado tras fallos", slog.Int("fallos", fallos))
			fallos = 0
		}
		if espera > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(espera):
			}
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-despertar:
		case <-sondeo.C:
		}
	}
}

// tramoSano: si una conexión (LISTEN o consumidor) duró más que esto antes de
// caer, la cuenta de fallos vuelve a empezar.
const tramoSano = time.Minute

// esperaCreciente: 100 ms, 200 ms, 400 ms… hasta max.
func esperaCreciente(fallos int, max time.Duration) time.Duration {
	d := 100 * time.Millisecond
	for i := 1; i < fallos && d < max; i++ {
		d *= 2
	}
	return min(d, max)
}

type relay struct {
	pool *pgxpool.Pool
	js   jetstream.JetStream
	opt  RelayOpts
	// espejo: subject NATS del evento → notificación.
	espejo map[string]Notificacion
	// sinStream: subjects que ningún stream captura → hora del próximo
	// intento. Solo lo usa la goroutine que drena.
	sinStream map[string]time.Time
}

type filaOutbox struct {
	ID      uuid.UUID
	Subject string
	Payload []byte
	Traza   *string
	// Espera: segundos desde el INSERT hasta la lectura, medidos con el reloj
	// de la BD (la latencia no mezcla relojes).
	Espera float64
}

// drenar publica lotes hasta vaciar el outbox o fallar.
func (r *relay) drenar(ctx context.Context) error {
	for {
		n, err := r.lote(ctx)
		if err != nil || n < r.opt.Lote {
			return err
		}
	}
}

// lote publica hasta opt.Lote filas pendientes y devuelve cuántas tomó. Las
// publicadas se marcan aunque una posterior falle (se reintenta después).
func (r *relay) lote(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, r.opt.TimeoutLote)
	defer cancel()
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("eventos: relay: iniciar transacción: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	// Los subjects apartados no se leen: si no, sus filas (las más antiguas)
	// llenarían cada lote y frenarían a los demás subjects.
	apartados := r.apartados(time.Now())
	rows, _ := tx.Query(ctx, `SELECT id, subject, payload, trace_context,
			EXTRACT(EPOCH FROM clock_timestamp() - creado_en)::float8
		FROM outbox WHERE publicado_en IS NULL AND subject <> ALL($2)
		ORDER BY creado_en, id LIMIT $1 FOR UPDATE SKIP LOCKED`, r.opt.Lote, apartados)
	filas, err := pgx.CollectRows(rows, pgx.RowToStructByPos[filaOutbox])
	leido := time.Now()
	if err != nil {
		return 0, fmt.Errorf("eventos: relay: leer outbox: %w", err)
	}
	if len(filas) == 0 {
		return 0, nil
	}
	ok := make([]uuid.UUID, 0, len(filas))
	var errPub error
	saltar := map[string]bool{}
	for _, f := range filas {
		if saltar[f.Subject] {
			continue // conserva el orden dentro del subject
		}
		err := r.publicar(ctx, f, leido)
		if err == nil {
			ok = append(ok, f.ID)
			continue
		}
		if !r.sinStreamPara(ctx, f.Subject, err) {
			errPub = err
			break // NATS caído o lento: lo que sigue espera al próximo intento
		}
		// Ningún stream captura el subject: se aparta y no frena a los demás.
		saltar[f.Subject] = true
		r.sinStream[f.Subject] = time.Now().Add(r.opt.ReintentoSinStream)
		mErroresRelay.Add(ctx, 1, metric.WithAttributes(attribute.String("motivo", "sin_stream")))
		r.opt.Logger.WarnContext(ctx, "ningún stream captura el subject; sus eventos esperan en el outbox",
			slog.String("subject", f.Subject), slog.Duration("reintento", r.opt.ReintentoSinStream))
	}
	if len(ok) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE outbox SET publicado_en = clock_timestamp() WHERE id = ANY($1)`, ok); err != nil {
			return 0, fmt.Errorf("eventos: relay: marcar publicados: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			// JetStream ya los tiene: se publicarán otra vez y Nats-Msg-Id
			// (o la inbox del consumidor) descarta el duplicado.
			return 0, fmt.Errorf("eventos: relay: confirmar marca: %w", err)
		}
	}
	return len(filas), errPub
}

// apartados devuelve los subjects sin stream cuyo reintento aún no llega y
// olvida los demás. Nunca nil: pgx codifica nil como NULL y "<> ALL(NULL)"
// no devolvería filas.
func (r *relay) apartados(ahora time.Time) []string {
	s := make([]string, 0, len(r.sinStream))
	for subj, hasta := range r.sinStream {
		if ahora.Before(hasta) {
			s = append(s, subj)
		} else {
			delete(r.sinStream, subj)
		}
	}
	return s
}

// sinStreamPara: el error de publicar se debe a que ningún stream captura
// el subject. Sin respuesta de JetStream puede ser eso o que JetStream aún
// no está listo (NATS recién reiniciado): se distingue preguntando por el
// stream del subject.
func (r *relay) sinStreamPara(ctx context.Context, subject string, err error) bool {
	if !errors.Is(err, jetstream.ErrNoStreamResponse) {
		return false
	}
	_, err = r.js.StreamNameBySubject(ctx, subject)
	return errors.Is(err, jetstream.ErrStreamNotFound)
}

// publicar envía una fila a JetStream y espera el PubAck. El span continúa
// la traza del cambio de negocio (trace_context) y viaja en la cabecera
// traceparent hasta el consumidor.
func (r *relay) publicar(ctx context.Context, f filaOutbox, leido time.Time) error {
	if f.Traza != nil {
		ctx = conTraza(ctx, *f.Traza)
	}
	ctx, span := otel.Tracer(nombreInstr).Start(ctx, f.Subject+" publish",
		trace.WithSpanKind(trace.SpanKindProducer), trace.WithAttributes(atributos(f.Subject, f.ID, "send")...))
	defer span.End()

	m := nats.NewMsg(f.Subject)
	m.Data = f.Payload
	m.Header.Set("Content-Type", ContentType)
	propagador.Inject(ctx, cabeceras(m.Header))
	ack, err := r.js.PublishMsg(ctx, m, jetstream.WithMsgID(f.ID.String()))
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "publicar")
		return fmt.Errorf("eventos: relay: publicar %s: %w", f.Subject, err)
	}
	mPublicados.Add(ctx, 1, metric.WithAttributes(attribute.Bool("duplicado", ack.Duplicate)))
	mLatencia.Record(ctx, f.Espera+time.Since(leido).Seconds())
	r.notificar(ctx, f)
	return nil
}

// cabeceras adapta nats.Header (sensible a mayúsculas) al propagador W3C:
// la clave queda "traceparent", como la escriben los demás lenguajes.
type cabeceras nats.Header

func (c cabeceras) Get(k string) string { return nats.Header(c).Get(k) }
func (c cabeceras) Set(k, v string)     { nats.Header(c).Set(k, v) }
func (c cabeceras) Keys() []string {
	ks := make([]string, 0, len(c))
	for k := range c {
		ks = append(ks, k)
	}
	return ks
}

// escuchar mantiene un LISTEN en una conexión propia y avisa en despertar
// con cada NOTIFY del outbox. Si la conexión se cae, reintenta.
func (r *relay) escuchar(ctx context.Context, despertar chan<- struct{}) {
	fallos := 0
	for ctx.Err() == nil {
		inicio := time.Now()
		err := r.escucharUnaVez(ctx, despertar)
		if ctx.Err() != nil {
			return
		}
		if time.Since(inicio) > tramoSano {
			fallos = 0 // una caída aislada tras un buen rato se registra otra vez
		}
		fallos++
		if fallos == 1 || fallos%12 == 0 {
			r.opt.Logger.WarnContext(ctx, "LISTEN del outbox interrumpido; el sondeo sigue activo",
				slog.Int("fallos", fallos), slog.Any("error", err))
		}
		select {
		case <-ctx.Done():
		case <-time.After(esperaCreciente(fallos, r.opt.EsperaMax)):
		}
	}
}

func (r *relay) escucharUnaVez(ctx context.Context, despertar chan<- struct{}) error {
	conn, err := pgx.ConnectConfig(ctx, r.pool.Config().ConnConfig.Copy())
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	if _, err := conn.Exec(ctx, "LISTEN "+canalOutbox); err != nil {
		return err
	}
	avisar(despertar) // lo encolado mientras no se escuchaba
	for {
		if _, err := conn.WaitForNotification(ctx); err != nil {
			return err
		}
		avisar(despertar)
	}
}

func avisar(c chan<- struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func (r *relay) limpiarPeriodicamente(ctx context.Context) {
	t := time.NewTicker(r.opt.IntervaloLimpieza)
	defer t.Stop()
	for {
		lctx, cancel := context.WithTimeout(ctx, time.Minute)
		if err := r.limpiar(lctx); err != nil && ctx.Err() == nil {
			r.opt.Logger.WarnContext(ctx, "limpieza del outbox falló", slog.Any("error", err))
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

const loteLimpieza = 1000

// limpiar borra en lotes el outbox publicado antes de Retencion y las claves
// de idempotencia vencidas (creadas antes de idem.TTL).
func (r *relay) limpiar(ctx context.Context) error {
	ahora := time.Now()
	sentencias := []struct {
		sql   string
		corte time.Time
	}{
		{`DELETE FROM outbox WHERE id IN (
			SELECT id FROM outbox WHERE publicado_en < $1 LIMIT $2)`, ahora.Add(-r.opt.Retencion)},
		{`DELETE FROM idempotencia WHERE (tenant_id, clave) IN (
			SELECT tenant_id, clave FROM idempotencia WHERE creado_en < $1 LIMIT $2)`, ahora.Add(-idem.TTL)},
	}
	for _, s := range sentencias {
		for {
			tag, err := r.pool.Exec(ctx, s.sql, s.corte, loteLimpieza)
			if err != nil {
				return err
			}
			if tag.RowsAffected() < loteLimpieza {
				break
			}
		}
	}
	return nil
}
