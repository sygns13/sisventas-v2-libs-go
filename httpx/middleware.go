package httpx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"runtime/debug"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/sygns13/sisventas-v2-libs-go/obs"
	"github.com/sygns13/sisventas-v2-libs-go/problem"
)

// HeaderRequestID es la cabecera de correlación (entrada y salida).
const HeaderRequestID = "X-Request-Id"

var reqIDValido = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// traced extrae traceparent, abre el tramo del servidor y registra métricas
// RED (otelhttp). /health/* no se traza.
func traced(h http.Handler) http.Handler {
	return otelhttp.NewHandler(h, "http.server",
		otelhttp.WithFilter(func(r *http.Request) bool { return !esSalud(r) }),
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string { return r.Method }),
	)
}

// core: request-id, deadline, recover → 500 RFC 9457, nombre del tramo por
// ruta y log de acceso.
func core(cfg Config) func(http.Handler) http.Handler {
	log := cfg.Logger
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			inicio := time.Now()

			id := r.Header.Get(HeaderRequestID)
			if !reqIDValido.MatchString(id) {
				id = nuevoID()
			}
			w.Header().Set(HeaderRequestID, id)
			ctx := obs.WithRequestID(r.Context(), id)
			ctx, cancel := context.WithTimeout(ctx, cfg.HandlerTimeout)
			defer cancel()
			r = r.WithContext(ctx)

			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			func() {
				defer func() {
					v := recover()
					if v == nil {
						return
					}
					if v == http.ErrAbortHandler {
						panic(v)
					}
					err := fmt.Errorf("panic: %v", v)
					log.ErrorContext(ctx, "panic en handler", "error", err, "stack", string(debug.Stack()))
					span := trace.SpanFromContext(ctx)
					span.RecordError(err)
					span.SetStatus(codes.Error, "panic")
					if ww.Status() == 0 {
						// Ya registrado arriba con el stack (P-PLT-08).
						problem.Render(ww, r, problem.Internal(err))
					}
				}()
				next.ServeHTTP(ww, r)
			}()

			// Deadline vencido sin respuesta: 503 RFC 9457.
			if ww.Status() == 0 && errors.Is(ctx.Err(), context.DeadlineExceeded) {
				problem.Write(ww, r, problem.New(http.StatusServiceUnavailable,
					"La petición excedió el tiempo máximo de procesamiento."))
			}

			ruta := ""
			if rc := chi.RouteContext(ctx); rc != nil {
				ruta = rc.RoutePattern()
			}
			if ruta != "" {
				span := trace.SpanFromContext(ctx)
				span.SetName(r.Method + " " + ruta)
				span.SetAttributes(attribute.String("http.route", ruta))
				if l, ok := otelhttp.LabelerFromContext(ctx); ok {
					l.Add(attribute.String("http.route", ruta))
				}
			}

			status := ww.Status()
			nivel := slog.LevelInfo
			switch {
			case status == 0 && r.Context().Err() != nil:
				status = 499 // cliente canceló o venció el deadline sin respuesta
				nivel = slog.LevelWarn
			case status == 0:
				status = http.StatusOK
			case status >= 500:
				nivel = slog.LevelError
			}
			if esSalud(r) && nivel == slog.LevelInfo {
				nivel = slog.LevelDebug
			}
			// Se registra la ruta (patrón), no el path: el path puede llevar
			// datos personales (DNI, RUC…). Solo sin ruta (404) va el path.
			attrs := []slog.Attr{slog.String("method", r.Method), slog.String("route", ruta)}
			if ruta == "" {
				attrs = append(attrs, slog.String("path", r.URL.Path))
			}
			log.LogAttrs(ctx, nivel, "http", append(attrs,
				slog.Int("status", status),
				slog.Int("bytes", ww.BytesWritten()),
				slog.Float64("dur_ms", float64(time.Since(inicio).Microseconds())/1000),
			)...)
		})
	}
}

func nuevoID() string {
	if u, err := uuid.NewV7(); err == nil {
		return u.String()
	}
	return uuid.NewString()
}
