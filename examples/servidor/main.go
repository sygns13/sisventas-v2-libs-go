// Servidor de ejemplo de libs-go (01-plataforma T4): salud, traceparent,
// logs JSON con trace_id, deadline/cancelación y errores RFC 9457.
//
//	go run ./examples/servidor
//	curl -i localhost:8080/health/live
//	curl -i -H "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" localhost:8080/api/ejemplo/hola
//	curl -i "localhost:8080/api/ejemplo/lento?seg=60"    # 503 al vencer SV_HTTP_HANDLER_TIMEOUT
//	curl -i localhost:8080/api/ejemplo/panico            # 500 RFC 9457
//
// Variables: SV_HTTP_ADDR, SV_HTTP_HANDLER_TIMEOUT, SV_OTEL_ENDPOINT, SV_LOG_LEVEL…
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sygns13/sisventas-v2-libs-go/config"
	"github.com/sygns13/sisventas-v2-libs-go/httpx"
	"github.com/sygns13/sisventas-v2-libs-go/obs"
	"github.com/sygns13/sisventas-v2-libs-go/problem"
)

func main() {
	if err := run(); err != nil {
		slog.Error("terminó con error", "error", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	shutdown, err := obs.Setup(ctx, "ejemplo")
	if err != nil {
		return err
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shutdown(sctx)
	}()

	cfg, err := config.Load[httpx.Config]("SV")
	if err != nil {
		return err
	}
	srv := httpx.NewServer(cfg, func(r chi.Router) {
		r.Route("/api/ejemplo", func(r chi.Router) {
			r.Get("/hola", hola)
			r.Get("/lento", lento)
			r.Get("/panico", func(http.ResponseWriter, *http.Request) { panic("ejemplo") })
		})
	})
	slog.InfoContext(ctx, "escuchando", "addr", srv.Addr)
	return httpx.Run(ctx, srv, 10*time.Second)
}

func hola(w http.ResponseWriter, r *http.Request) {
	slog.InfoContext(r.Context(), "saludo")
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"mensaje": "hola"})
}

// lento espera seg segundos o hasta que el contexto termine.
func lento(w http.ResponseWriter, r *http.Request) {
	seg, err := strconv.Atoi(r.URL.Query().Get("seg"))
	if err != nil || seg < 0 {
		problem.Write(w, r, problem.Validation("Parámetro inválido.", map[string]string{"seg": "entero ≥ 0"}))
		return
	}
	select {
	case <-time.After(time.Duration(seg) * time.Second):
		httpx.WriteJSON(w, http.StatusOK, map[string]int{"esperado": seg})
	case <-r.Context().Done():
		slog.WarnContext(r.Context(), "cortado por contexto", "error", r.Context().Err())
	}
}
