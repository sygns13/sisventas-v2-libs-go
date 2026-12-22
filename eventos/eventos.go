// Package eventos implementa el contrato de eventos de ADR-015 (01-plataforma
// design §4.2): sobre CloudEvents 1.0, outbox transaccional (Enqueue), relay
// a NATS JetStream (RunRelay) y consumidor idempotente con DLQ (Consume).
//
// Garantía: at-least-once (outbox + JetStream) + inbox en la misma
// transacción que el efecto = efecto exactly-once en el consumidor. No hay
// orden global; el handler descarta versiones antiguas con AggregateVersion
// (R82).
//
// Roles (datos): Enqueue y Consume usan el pool del rol <svc>_app (RLS por
// tenant); RunRelay usa un pool del rol <svc>_relay (BYPASSRLS, solo outbox).
package eventos

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/sygns13/sisventas-v2-libs-go/datos"
	"github.com/sygns13/sisventas-v2-libs-go/tenant"
)

const (
	// SpecVersion de CloudEvents.
	SpecVersion = "1.0"
	// DataContentType de data: siempre JSON.
	DataContentType = "application/json"
	// ContentType del mensaje NATS (CloudEvents en modo estructurado).
	ContentType = "application/cloudevents+json"

	// canalOutbox: NOTIFY del trigger de outbox (migración 00002).
	canalOutbox = "sv_outbox"
	nombreInstr = "github.com/sygns13/sisventas-v2-libs-go/eventos"
)

var (
	reTipo        = regexp.MustCompile(`^pe\.sisventas\.([a-z][a-z0-9-]*)\.([A-Z][A-Za-z0-9]*)\.v([1-9][0-9]*)$`)
	reSource      = regexp.MustCompile(`^/sisventas/[a-z][a-z0-9-]*$`)
	reTraceParent = regexp.MustCompile(`^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)
)

// ErrSobreInvalido: el evento no cumple el contrato (contratos/eventos/_comun/
// sobre.v1.schema.json). Enqueue lo devuelve envuelto; un consumidor manda
// esos mensajes a la DLQ sin reintentar.
var ErrSobreInvalido = errors.New("eventos: sobre inválido")

// Event es un evento con su sobre CloudEvents 1.0 (ADR-015 §1). Se serializa
// como el sobre JSON del contrato.
type Event struct {
	ID               uuid.UUID       // id: UUIDv7 = Nats-Msg-Id. Vacío: Enqueue lo genera
	Source           string          // /sisventas/<servicio>. Vacío: /sisventas/<contexto del tipo>, que es el servicio productor (un servicio por contexto, eventos.md §2; R91)
	Type             string          // pe.sisventas.<contexto>.<Evento>.v<N>
	Subject          uuid.UUID       // id del agregado
	Time             time.Time       // UTC. Vacío: Enqueue pone la hora actual
	TenantID         uuid.UUID       // tenantid. Enqueue lo toma del contexto (tenant.From)
	CorrelationID    uuid.UUID       // vacío: el del evento que se procesa, o el propio id
	CausationID      uuid.UUID       // vacío: el id del evento que se procesa (si hay)
	TraceParent      string          // W3C. Vacío: el del span actual
	AggregateVersion int64           // versión del agregado tras el cambio (≥ 1)
	Data             json.RawMessage // payload: objeto JSON
}

// sobre es la forma JSON de Event.
type sobre struct {
	SpecVersion      string          `json:"specversion"`
	ID               uuid.UUID       `json:"id"`
	Source           string          `json:"source"`
	Type             string          `json:"type"`
	Subject          uuid.UUID       `json:"subject"`
	Time             time.Time       `json:"time"`
	DataContentType  string          `json:"datacontenttype"`
	TenantID         uuid.UUID       `json:"tenantid"`
	CorrelationID    uuid.UUID       `json:"correlationid"`
	CausationID      *uuid.UUID      `json:"causationid,omitempty"`
	TraceParent      string          `json:"traceparent"`
	AggregateVersion int64           `json:"aggregateversion"`
	Data             json.RawMessage `json:"data"`
}

// MarshalJSON escribe el sobre CloudEvents.
func (e Event) MarshalJSON() ([]byte, error) {
	s := sobre{
		SpecVersion: SpecVersion, ID: e.ID, Source: e.Source, Type: e.Type, Subject: e.Subject,
		Time: e.Time.UTC(), DataContentType: DataContentType, TenantID: e.TenantID,
		CorrelationID: e.CorrelationID, TraceParent: e.TraceParent,
		AggregateVersion: e.AggregateVersion, Data: e.Data,
	}
	if e.CausationID != uuid.Nil {
		s.CausationID = &e.CausationID
	}
	return json.Marshal(s)
}

// UnmarshalJSON lee un sobre CloudEvents y valida el contrato.
func (e *Event) UnmarshalJSON(b []byte) error {
	var s sobre
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("%w: %w", ErrSobreInvalido, err)
	}
	if s.SpecVersion != SpecVersion {
		return fmt.Errorf("%w: specversion %q", ErrSobreInvalido, s.SpecVersion)
	}
	if s.DataContentType != DataContentType {
		return fmt.Errorf("%w: datacontenttype %q", ErrSobreInvalido, s.DataContentType)
	}
	*e = Event{
		ID: s.ID, Source: s.Source, Type: s.Type, Subject: s.Subject, Time: s.Time.UTC(),
		TenantID: s.TenantID, CorrelationID: s.CorrelationID, TraceParent: s.TraceParent,
		AggregateVersion: s.AggregateVersion, Data: s.Data,
	}
	if s.CausationID != nil {
		e.CausationID = *s.CausationID
	}
	return e.validar()
}

// Decode deserializa Data en v.
func (e Event) Decode(v any) error { return json.Unmarshal(e.Data, v) }

// Nuevo arma un evento del tipo dado para el agregado, con data serializada
// a JSON (debe ser un objeto). Enqueue completa el resto del sobre.
func Nuevo(tipo string, agregado uuid.UUID, version int64, data any) (Event, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return Event{}, fmt.Errorf("eventos: serializar data de %s: %w", tipo, err)
	}
	return Event{Type: tipo, Subject: agregado, AggregateVersion: version, Data: b}, nil
}

// SubjectNATS deriva el subject NATS del tipo (ADR-015 §2):
// pe.sisventas.ventas.VentaConfirmada.v1 → sv.ventas.venta_confirmada.v1.
func SubjectNATS(tipo string) (string, error) {
	m := reTipo.FindStringSubmatch(tipo)
	if m == nil {
		return "", fmt.Errorf("%w: type %q no sigue pe.sisventas.<contexto>.<Evento>.v<N>", ErrSobreInvalido, tipo)
	}
	return "sv." + m[1] + "." + snake(m[2]) + ".v" + m[3], nil
}

// contexto devuelve el <contexto> de un tipo válido.
func contexto(tipo string) string {
	if m := reTipo.FindStringSubmatch(tipo); m != nil {
		return m[1]
	}
	return ""
}

// snake: VentaConfirmada → venta_confirmada; GREEmitida → gre_emitida.
func snake(s string) string {
	r := []rune(s)
	var b strings.Builder
	for i, c := range r {
		if unicode.IsUpper(c) {
			if i > 0 && (!unicode.IsUpper(r[i-1]) || (i+1 < len(r) && unicode.IsLower(r[i+1]))) {
				b.WriteByte('_')
			}
			c = unicode.ToLower(c)
		}
		b.WriteRune(c)
	}
	return b.String()
}

// validar comprueba el contrato del sobre (campos obligatorios y formatos).
func (e Event) validar() error {
	var faltas []string
	add := func(cond bool, msg string) {
		if cond {
			faltas = append(faltas, msg)
		}
	}
	add(e.ID == uuid.Nil, "id vacío")
	add(e.ID != uuid.Nil && e.ID.Version() != 7, "id no es UUIDv7")
	add(!reSource.MatchString(e.Source), fmt.Sprintf("source %q", e.Source))
	add(!reTipo.MatchString(e.Type), fmt.Sprintf("type %q", e.Type))
	add(e.Subject == uuid.Nil, "subject vacío")
	add(e.Time.IsZero(), "time vacío")
	add(e.TenantID == uuid.Nil, "tenantid vacío")
	add(e.CorrelationID == uuid.Nil, "correlationid vacío")
	add(!reTraceParent.MatchString(e.TraceParent), "traceparent inválido")
	add(e.AggregateVersion < 1, "aggregateversion < 1")
	add(!esObjeto(e.Data), "data no es un objeto JSON")
	if len(faltas) > 0 {
		return fmt.Errorf("%w: %s", ErrSobreInvalido, strings.Join(faltas, "; "))
	}
	return nil
}

func esObjeto(b json.RawMessage) bool {
	s := strings.TrimLeft(string(b), " \t\r\n")
	return strings.HasPrefix(s, "{") && json.Valid(b)
}

type ctxEvento struct{}

// conEvento marca ctx con el evento que se está procesando: los eventos que
// el handler encole lo tendrán como causa.
func conEvento(ctx context.Context, e Event) context.Context {
	return context.WithValue(ctx, ctxEvento{}, e)
}

// Actual devuelve el evento que procesa el handler de Consume.
func Actual(ctx context.Context) (Event, bool) {
	e, ok := ctx.Value(ctxEvento{}).(Event)
	return e, ok
}

// Enqueue escribe e en outbox dentro de tx, la misma transacción que el
// cambio de negocio (ADR-015 §3): tx debe venir de datos.InTenantTx. Completa
// el sobre (id UUIDv7, time, source, tenantid del contexto, correlationid,
// causationid y traceparent del span actual) y lo valida. Sin tenant en el
// contexto devuelve datos.ErrSinTenant.
func Enqueue(ctx context.Context, tx pgx.Tx, e Event) error {
	return encolar(ctx, tx, []Event{e})
}

// EnqueueLote es Enqueue para varios eventos del mismo tenant, en orden y en
// un solo viaje a la BD (pgx.Batch): para un cambio que publica muchos (p. ej.
// republicar los productos de una unidad de medida, R335). Todos o ninguno:
// si un sobre es inválido no se escribe nada. Comparten un span "create".
// Los sobres se arman en memoria: el llamador acota el tamaño del lote.
func EnqueueLote(ctx context.Context, tx pgx.Tx, evs []Event) error {
	if len(evs) == 0 {
		return nil
	}
	return encolar(ctx, tx, evs)
}

// creado_en = clock_timestamp() (hora del INSERT), no now() (inicio de la
// transacción): sv.outbox.latencia no suma lo que dura el cambio de negocio.
const insertarOutbox = `INSERT INTO outbox (id, tenant_id, subject, tipo, payload, trace_context, creado_en)
	 VALUES ($1, $2, $3, $4, $5, $6, clock_timestamp())`

// encolar completa, valida e inserta evs (al menos uno).
func encolar(ctx context.Context, tx pgx.Tx, evs []Event) error {
	tid, ok := tenant.From(ctx)
	if !ok {
		return datos.ErrSinTenant
	}
	listos := make([]Event, len(evs))
	subjects := make([]string, len(evs))
	for i, e := range evs {
		var err error
		if listos[i], subjects[i], err = completar(ctx, tid, e); err != nil {
			return err
		}
	}

	attrs := atributos(subjects[0], listos[0].ID, "create")
	if len(evs) > 1 {
		attrs = append(attrs, attribute.Int("messaging.batch.message_count", len(evs)))
	}
	ctx, span := otel.Tracer(nombreInstr).Start(ctx, subjects[0]+" create",
		trace.WithSpanKind(trace.SpanKindProducer), trace.WithAttributes(attrs...))
	defer span.End()

	lote := &pgx.Batch{}
	for i := range listos {
		e := &listos[i]
		if e.TraceParent == "" {
			e.TraceParent = traceParent(ctx)
		}
		if err := e.validar(); err != nil {
			span.SetStatus(codes.Error, "sobre inválido")
			return err
		}
		payload, err := json.Marshal(*e)
		if err != nil {
			return fmt.Errorf("eventos: serializar sobre: %w", err)
		}
		lote.Queue(insertarOutbox, e.ID, tid, subjects[i], e.Type, json.RawMessage(payload), e.TraceParent)
	}
	var err error
	if len(listos) == 1 {
		q := lote.QueuedQueries[0]
		_, err = tx.Exec(ctx, q.SQL, q.Arguments...)
	} else {
		err = tx.SendBatch(ctx, lote).Close()
	}
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "insertar en outbox")
		return fmt.Errorf("eventos: insertar en outbox: %w", err)
	}
	return nil
}

// completar llena los campos del sobre que faltan (salvo traceparent) y
// devuelve el subject NATS.
func completar(ctx context.Context, tid uuid.UUID, e Event) (Event, string, error) {
	if e.TenantID != uuid.Nil && e.TenantID != tid {
		return e, "", fmt.Errorf("%w: tenantid distinto del tenant del contexto", ErrSobreInvalido)
	}
	e.TenantID = tid
	subj, err := SubjectNATS(e.Type)
	if err != nil {
		return e, "", err
	}
	if e.ID == uuid.Nil {
		if e.ID, err = uuid.NewV7(); err != nil {
			return e, "", fmt.Errorf("eventos: generar id: %w", err)
		}
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC()
	if e.Source == "" {
		e.Source = "/sisventas/" + contexto(e.Type)
	}
	if causa, ok := Actual(ctx); ok {
		if e.CausationID == uuid.Nil {
			e.CausationID = causa.ID
		}
		if e.CorrelationID == uuid.Nil {
			e.CorrelationID = causa.CorrelationID
		}
	}
	if e.CorrelationID == uuid.Nil {
		e.CorrelationID = e.ID
	}
	return e, subj, nil
}

func atributos(subj string, id uuid.UUID, op string) []attribute.KeyValue {
	return []attribute.KeyValue{
		attribute.String("messaging.system", "nats"),
		attribute.String("messaging.destination.name", subj),
		attribute.String("messaging.message.id", id.String()),
		attribute.String("messaging.operation.type", op),
	}
}

var propagador = propagation.TraceContext{}

// traceParent del span de ctx. Sin span válido (OTel sin configurar) genera
// uno nuevo, no muestreado, para cumplir el contrato.
func traceParent(ctx context.Context) string {
	c := propagation.MapCarrier{}
	propagador.Inject(ctx, c)
	if tp := c.Get("traceparent"); tp != "" {
		return tp
	}
	var b [24]byte
	_, _ = rand.Read(b[:])
	return "00-" + hex.EncodeToString(b[:16]) + "-" + hex.EncodeToString(b[16:]) + "-00"
}

// conTraza devuelve ctx con el span remoto de traceparent (si es válido).
func conTraza(ctx context.Context, traceparent string) context.Context {
	if traceparent == "" {
		return ctx
	}
	return propagador.Extract(ctx, propagation.MapCarrier{"traceparent": traceparent})
}
