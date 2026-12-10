package obs

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"

	"go.opentelemetry.io/otel/trace"
)

type ctxKey int

const (
	keyRequestID ctxKey = iota
	keyTenantID
)

// WithRequestID guarda el id de la petición en el contexto.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, keyRequestID, id)
}

// RequestID devuelve el id de la petición, o "".
func RequestID(ctx context.Context) string {
	s, _ := ctx.Value(keyRequestID).(string)
	return s
}

// WithTenantID guarda el tenant del principal en el contexto (lo fija auth).
func WithTenantID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, keyTenantID, id)
}

// TenantID devuelve el tenant del contexto, o "".
func TenantID(ctx context.Context) string {
	s, _ := ctx.Value(keyTenantID).(string)
	return s
}

// Redactado reemplaza el valor de atributos sensibles.
const Redactado = "[REDACTADO]"

// Claves cuyo valor nunca se registra: secretos y datos personales
// (H-PLT-06, ADR-020). subcadenas: se buscan dentro de la clave; segmentos:
// deben ser una parte completa de la clave separada por _ . - (evita que
// "ruc" coincida con "estructura").
var (
	subcadenasSensibles = []string{
		"password", "contrasena", "contraseña", "secret", "secreto", "token",
		"authorization", "cookie", "api_key", "apikey", "private_key", "llave",
		"email", "correo", "documento", "telefono", "teléfono", "celular",
		"direccion", "dirección",
	}
	segmentosSensibles = map[string]bool{"dni": true, "ruc": true, "ce": true, "pasaporte": true}
)

func esSensible(k string) bool {
	k = strings.ToLower(k)
	for _, s := range subcadenasSensibles {
		if strings.Contains(k, s) {
			return true
		}
	}
	for seg := range strings.FieldsFuncSeq(k, func(r rune) bool { return r == '_' || r == '.' || r == '-' }) {
		if segmentosSensibles[seg] {
			return true
		}
	}
	return false
}

func enmascarar(a slog.Attr) slog.Attr {
	if a.Value.Kind() == slog.KindGroup {
		attrs := a.Value.Group()
		out := make([]slog.Attr, len(attrs))
		for i, x := range attrs {
			out[i] = enmascarar(x)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	}
	if esSensible(a.Key) {
		return slog.String(a.Key, Redactado)
	}
	return a
}

// NewHandler envuelve h: agrega trace_id, span_id, request_id y tenant_id
// desde el contexto y enmascara atributos sensibles.
func NewHandler(h slog.Handler) slog.Handler { return &ctxHandler{next: h} }

type ctxHandler struct{ next slog.Handler }

func (h *ctxHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}

func (h *ctxHandler) Handle(ctx context.Context, r slog.Record) error {
	nr := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool { nr.AddAttrs(enmascarar(a)); return true })
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		nr.AddAttrs(slog.String("trace_id", sc.TraceID().String()),
			slog.String("span_id", sc.SpanID().String()))
	}
	if id := RequestID(ctx); id != "" {
		nr.AddAttrs(slog.String("request_id", id))
	}
	if id := TenantID(ctx); id != "" {
		nr.AddAttrs(slog.String("tenant_id", id))
	}
	return h.next.Handle(ctx, nr)
}

func (h *ctxHandler) WithAttrs(as []slog.Attr) slog.Handler {
	m := make([]slog.Attr, len(as))
	for i, a := range as {
		m[i] = enmascarar(a)
	}
	return &ctxHandler{next: h.next.WithAttrs(m)}
}

func (h *ctxHandler) WithGroup(n string) slog.Handler {
	return &ctxHandler{next: h.next.WithGroup(n)}
}

// NewJSONLogger crea un logger JSON (stdout en servicios) con NewHandler.
func NewJSONLogger(w io.Writer, level slog.Leveler) *slog.Logger {
	return slog.New(NewHandler(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})))
}

// fanout envía cada registro a varios handlers.
type fanout []slog.Handler

func (f fanout) Enabled(ctx context.Context, l slog.Level) bool {
	for _, h := range f {
		if h.Enabled(ctx, l) {
			return true
		}
	}
	return false
}

func (f fanout) Handle(ctx context.Context, r slog.Record) error {
	var errs []error
	for _, h := range f {
		if h.Enabled(ctx, r.Level) {
			errs = append(errs, h.Handle(ctx, r.Clone()))
		}
	}
	return errors.Join(errs...)
}

func (f fanout) WithAttrs(as []slog.Attr) slog.Handler {
	out := make(fanout, len(f))
	for i, h := range f {
		out[i] = h.WithAttrs(as)
	}
	return out
}

func (f fanout) WithGroup(n string) slog.Handler {
	out := make(fanout, len(f))
	for i, h := range f {
		out[i] = h.WithGroup(n)
	}
	return out
}
