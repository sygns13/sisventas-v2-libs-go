package eventos

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/sygns13/sisventas-v2-libs-go/datos"
	"github.com/sygns13/sisventas-v2-libs-go/tenant"
)

// Handler aplica el efecto de un evento dentro de tx, la misma transacción
// que registra el evento en la inbox: si devuelve error (o entra en pánico)
// se deshace todo y el mensaje se reintenta. ctx trae el tenant del evento
// (tenant.From) y el evento (Actual); su deadline es algo menor que AckWait.
// Para descartar versiones antiguas del agregado, comparar AggregateVersion
// con la versión guardada (R82). Un error sin arreglo se marca con Permanente.
type Handler func(ctx context.Context, tx pgx.Tx, e Event) error

// ConsumerSpec configura Consume. Los valores cero toman el default (R80).
type ConsumerSpec struct {
	Pool     *pgxpool.Pool // rol <svc>_app: inbox y efecto bajo RLS del tenant del evento
	Stream   string        // p. ej. VENTAS
	Durable  string        // nombre del consumidor: durable de JetStream, inbox.consumidor y sv.dlq.<Durable>
	Subjects []string      // filtro; vacío = todo el stream

	MaxDeliver int             // intentos antes de la DLQ (5)
	BackOff    []time.Duration // espera antes de cada reintento, según el intento (1 s, 5 s, 30 s, 2 min)
	AckWait    time.Duration   // sin ack en este plazo, JetStream lo reentrega (30 s)
	// Lote: mensajes pedidos por adelantado (10). Esperan en el cliente
	// mientras se procesa el anterior y su AckWait corre: con handlers de
	// varios segundos conviene bajarlo (las reentregas cuentan como intentos).
	Lote int

	Logger *slog.Logger // nil = slog.Default()
}

// entregasExtraDLQ: entregas que JetStream permite tras MaxDeliver, por si
// falló la publicación en la DLQ o hubo reentregas por AckWait (un mensaje
// precargado que esperó demasiado). En ellas el handler se ejecuta igual (la
// inbox descarta lo ya aplicado) y un fallo va directo a la DLQ. Agotadas,
// JetStream deja de entregar el mensaje.
const entregasExtraDLQ = 3

var reDurable = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func (s ConsumerSpec) conDefaults() (ConsumerSpec, error) {
	if s.Pool == nil {
		return s, errors.New("eventos: ConsumerSpec sin Pool")
	}
	if s.Stream == "" {
		return s, errors.New("eventos: ConsumerSpec sin Stream")
	}
	if !reDurable.MatchString(s.Durable) {
		return s, fmt.Errorf("eventos: Durable %q inválido (letras, dígitos, _ y -)", s.Durable)
	}
	if s.MaxDeliver <= 0 {
		s.MaxDeliver = 5
	}
	if len(s.BackOff) == 0 {
		s.BackOff = []time.Duration{time.Second, 5 * time.Second, 30 * time.Second, 2 * time.Minute}
	}
	if s.AckWait <= 0 {
		s.AckWait = 30 * time.Second
	}
	if s.Lote <= 0 {
		s.Lote = 10
	}
	if s.Logger == nil {
		s.Logger = slog.Default()
	}
	s.Logger = s.Logger.With(slog.String("consumidor", s.Durable))
	return s, nil
}

// SubjectDLQ del consumidor (ADR-015 §4).
func SubjectDLQ(durable string) string { return "sv.dlq." + durable }

type errPermanente struct{ error }

func (e errPermanente) Unwrap() error { return e.error }

// Permanente marca err como definitivo: el evento va a la DLQ sin reintentos.
func Permanente(err error) error {
	if err == nil {
		return nil
	}
	return errPermanente{err}
}

func esPermanente(err error) bool {
	var p errPermanente
	return errors.As(err, &p) || errors.Is(err, ErrSobreInvalido)
}

// Consume crea o actualiza el consumidor durable (pull, AckExplicit; R85) y
// procesa sus mensajes uno a uno hasta que ctx termine; entonces devuelve
// nil. Solo devuelve error si spec es inválida. Si NATS no está, reintenta.
//
// Por mensaje: valida el sobre, fija el tenant del evento (RLS) e inserta
// (consumidor, id) en inbox en la misma transacción que el handler; si ya
// estaba, es un duplicado y solo se confirma. Si el handler falla se
// reintenta con BackOff; en el intento MaxDeliver, o si el error es
// permanente, el sobre no cumple el contrato o no trae tenantid, el mensaje
// va a sv.dlq.<Durable> (R81).
func Consume(ctx context.Context, js jetstream.JetStream, spec ConsumerSpec, h Handler) error {
	if js == nil || h == nil {
		return errors.New("eventos: Consume sin JetStream o sin Handler")
	}
	spec, err := spec.conDefaults()
	if err != nil {
		return err
	}
	c := &consumidor{js: js, spec: spec, h: h}
	// Las series sv.eventos.dlq del consumidor nacen en 0: si nacieran con el
	// primer evento a la DLQ (valor 1), increase() en la alerta daría 0 (R101).
	// Mismos atributos que en aDLQ.
	for _, publicado := range []bool{true, false} {
		mDLQ.Add(ctx, 0, metric.WithAttributes(
			attribute.String("consumidor", spec.Durable), attribute.Bool("publicado", publicado)))
	}
	fallos := 0
	for ctx.Err() == nil {
		inicio := time.Now()
		err := c.ciclo(ctx)
		if ctx.Err() != nil {
			break
		}
		if time.Since(inicio) > tramoSano {
			fallos = 0 // una caída aislada tras un buen rato se registra otra vez
		}
		fallos++
		if fallos == 1 || fallos%12 == 0 {
			spec.Logger.WarnContext(ctx, "consumidor interrumpido; se reintenta",
				slog.Int("fallos", fallos), slog.Any("error", err))
		}
		select {
		case <-ctx.Done():
		case <-time.After(esperaCreciente(fallos, 5*time.Second)):
		}
	}
	return nil
}

type consumidor struct {
	js   jetstream.JetStream
	spec ConsumerSpec
	h    Handler
}

func (c *consumidor) config() jetstream.ConsumerConfig {
	return jetstream.ConsumerConfig{
		Durable:        c.spec.Durable,
		FilterSubjects: c.spec.Subjects,
		// Un durable nuevo empieza por lo más antiguo que retiene el stream
		// (R89): un consumidor desplegado después que su productor no pierde
		// eventos; la inbox y aggregateversion evitan efectos repetidos.
		DeliverPolicy: jetstream.DeliverAllPolicy,
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       c.spec.AckWait,
		// Las esperas entre reintentos las pone procesar con NakWithDelay;
		// sin BackOff del servidor, que reemplazaría AckWait.
		MaxDeliver: c.spec.MaxDeliver + entregasExtraDLQ,
	}
}

// ciclo crea el consumidor e itera sus mensajes hasta un error o hasta que
// ctx termine.
func (c *consumidor) ciclo(ctx context.Context) error {
	cons, err := c.js.CreateOrUpdateConsumer(ctx, c.spec.Stream, c.config())
	if err != nil {
		return fmt.Errorf("eventos: crear consumidor %s: %w", c.spec.Durable, err)
	}
	it, err := cons.Messages(jetstream.PullMaxMessages(c.spec.Lote))
	if err != nil {
		return fmt.Errorf("eventos: leer de %s: %w", c.spec.Durable, err)
	}
	defer it.Stop()
	for {
		msg, err := it.Next(jetstream.NextContext(ctx))
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		c.procesar(ctx, msg)
	}
}

var errDuplicado = errors.New("evento ya procesado")

// procesar aplica un mensaje y lo confirma, lo reintenta o lo manda a la DLQ.
func (c *consumidor) procesar(ctx context.Context, msg jetstream.Msg) {
	entrega := 1
	meta, _ := msg.Metadata()
	if meta != nil {
		entrega = int(meta.NumDelivered)
	}

	var e Event
	errSobre := json.Unmarshal(msg.Data(), &e)
	traza := msg.Headers().Get("traceparent")
	if traza == "" && errSobre == nil {
		traza = e.TraceParent
	}
	ctx, span := otel.Tracer(nombreInstr).Start(conTraza(ctx, traza), msg.Subject()+" process",
		trace.WithSpanKind(trace.SpanKindConsumer), trace.WithAttributes(
			attribute.String("messaging.system", "nats"),
			attribute.String("messaging.destination.name", msg.Subject()),
			attribute.String("messaging.consumer.group.name", c.spec.Durable),
			attribute.String("messaging.message.id", e.ID.String()),
			attribute.String("messaging.operation.type", "process"),
			attribute.Int("messaging.nats.delivery_count", entrega),
		))
	defer span.End()

	if errSobre != nil {
		c.aDLQ(ctx, msg, meta, entrega, errSobre)
		return
	}
	err := c.aplicar(ctx, e)
	switch {
	case err == nil || errors.Is(err, errDuplicado):
		res := "ok"
		if err != nil {
			res = "duplicado"
		}
		if errAck := msg.Ack(); errAck != nil {
			// Se reentregará y la inbox lo descartará.
			c.spec.Logger.WarnContext(ctx, "no se pudo confirmar el mensaje", slog.Any("error", errAck))
		}
		c.contar(ctx, res)
	case ctx.Err() != nil:
		// Apagado: que otra instancia lo tome ya.
		_ = msg.Nak()
	case esPermanente(err) || entrega >= c.spec.MaxDeliver:
		span.RecordError(err)
		span.SetStatus(codes.Error, "dlq")
		c.aDLQ(ctx, msg, meta, entrega, err)
	default:
		span.RecordError(err)
		span.SetStatus(codes.Error, "reintento")
		espera := c.spec.BackOff[min(entrega, len(c.spec.BackOff))-1]
		c.spec.Logger.WarnContext(ctx, "handler falló; se reintenta",
			slog.String("tipo", e.Type), slog.String("event_id", e.ID.String()),
			slog.Int("intento", entrega), slog.Duration("espera", espera), slog.Any("error", err))
		_ = msg.NakWithDelay(espera)
		c.contar(ctx, "reintento")
	}
}

// aplicar ejecuta inbox + handler en una transacción del tenant del evento.
// Un pánico del handler se convierte en error (tras el rollback).
func (c *consumidor) aplicar(ctx context.Context, e Event) (err error) {
	ctx = conEvento(tenant.With(ctx, e.TenantID), e)
	ctx, cancel := context.WithTimeout(ctx, c.spec.AckWait-c.spec.AckWait/10)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("pánico en el handler: %v", p)
		}
	}()
	var tras []func()
	ctx = context.WithValue(ctx, ctxTrasCommit{}, &tras)
	err = datos.InTenantTx(ctx, c.spec.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`INSERT INTO inbox (tenant_id, consumidor, event_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
			e.TenantID, c.spec.Durable, e.ID)
		if err != nil {
			return fmt.Errorf("eventos: inbox: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return errDuplicado // rollback: no hay nada que deshacer
		}
		return c.h(ctx, tx, e)
	})
	if err != nil {
		return err
	}
	for _, fn := range tras {
		fn()
	}
	return nil
}

type ctxTrasCommit struct{}

// TrasCommit corre fn cuando la transacción del evento que procesa el handler
// de Consume quedó confirmada; si no se confirma, no corre. Es para lo que no
// se deshace con la transacción (métricas, logs): si falla el commit, el
// evento se vuelve a entregar y se contaría dos veces. No es un lugar para
// efectos de negocio: si el proceso cae justo después del commit, fn se
// pierde. Con un ctx que no es de Consume, corre en el acto.
func TrasCommit(ctx context.Context, fn func()) {
	if tras, ok := ctx.Value(ctxTrasCommit{}).(*[]func()); ok {
		*tras = append(*tras, fn)
		return
	}
	fn()
}

// Cabeceras de un mensaje en la DLQ.
const (
	CabeceraDLQConsumidor = "Sv-Dlq-Consumidor"
	CabeceraDLQMotivo     = "Sv-Dlq-Motivo"
	CabeceraDLQSubject    = "Sv-Dlq-Subject"
	CabeceraDLQStream     = "Sv-Dlq-Stream"
	CabeceraDLQSecuencia  = "Sv-Dlq-Secuencia"
	CabeceraDLQEntregas   = "Sv-Dlq-Entregas"
)

// aDLQ publica el mensaje original en sv.dlq.<Durable> con el motivo y lo
// termina. Si la DLQ no responde, lo devuelve con espera: en la siguiente
// entrega (> MaxDeliver) un nuevo fallo vuelve a intentar la DLQ. En la
// última entrega que JetStream permite ya no hay otra: el fallo se cuenta en
// sv.eventos.dlq (publicado=false) para que salte la alerta, y el mensaje
// sigue en su stream (stream y secuencia en el log) para recuperarlo.
func (c *consumidor) aDLQ(ctx context.Context, msg jetstream.Msg, meta *jetstream.MsgMetadata, entrega int, motivo error) {
	m := nats.NewMsg(SubjectDLQ(c.spec.Durable))
	m.Data = msg.Data()
	for k, v := range msg.Headers() {
		if !strings.HasPrefix(k, "Nats-") {
			m.Header[k] = v
		}
	}
	var stream string
	var seq uint64
	if meta != nil {
		stream, seq = meta.Stream, meta.Sequence.Stream
	}
	m.Header.Set(CabeceraDLQConsumidor, c.spec.Durable)
	m.Header.Set(CabeceraDLQMotivo, truncar(motivo.Error(), 1024))
	m.Header.Set(CabeceraDLQSubject, msg.Subject())
	m.Header.Set(CabeceraDLQStream, stream)
	m.Header.Set(CabeceraDLQSecuencia, strconv.FormatUint(seq, 10))
	m.Header.Set(CabeceraDLQEntregas, strconv.Itoa(entrega))
	id := fmt.Sprintf("dlq.%s.%s.%d", c.spec.Durable, stream, seq)

	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := c.js.PublishMsg(pctx, m, jetstream.WithMsgID(id)); err != nil {
		if entrega < c.spec.MaxDeliver+entregasExtraDLQ {
			c.spec.Logger.ErrorContext(ctx, "no se pudo publicar en la DLQ; se reintenta",
				slog.String("subject", msg.Subject()), slog.Any("error", err))
			_ = msg.NakWithDelay(c.spec.BackOff[0])
			return
		}
		_ = msg.TermWithReason("dlq fallida")
		mDLQ.Add(ctx, 1, metric.WithAttributes(
			attribute.String("consumidor", c.spec.Durable), attribute.Bool("publicado", false)))
		c.contar(ctx, "dlq_fallida")
		c.spec.Logger.ErrorContext(ctx, "no se pudo publicar en la DLQ en la última entrega; el evento queda solo en su stream",
			slog.String("subject", msg.Subject()), slog.String("stream", stream),
			slog.Uint64("secuencia", seq), slog.Int("entregas", entrega),
			slog.Any("motivo", motivo), slog.Any("error", err))
		return
	}
	_ = msg.TermWithReason("dlq")
	mDLQ.Add(ctx, 1, metric.WithAttributes(
		attribute.String("consumidor", c.spec.Durable), attribute.Bool("publicado", true)))
	c.contar(ctx, "dlq")
	c.spec.Logger.ErrorContext(ctx, "evento enviado a la DLQ",
		slog.String("subject", msg.Subject()), slog.String("stream", stream),
		slog.Uint64("secuencia", seq), slog.Int("entregas", entrega), slog.Any("motivo", motivo))
}

func (c *consumidor) contar(ctx context.Context, resultado string) {
	mProcesados.Add(ctx, 1, metric.WithAttributes(
		attribute.String("consumidor", c.spec.Durable), attribute.String("resultado", resultado)))
}

// truncar deja s en una línea (las cabeceras NATS no admiten saltos) y en
// n bytes como máximo, sin cortar un carácter.
func truncar(s string, n int) string {
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}
