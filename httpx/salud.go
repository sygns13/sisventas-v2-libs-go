package httpx

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"

	"github.com/sygns13/sisventas-v2-libs-go/problem"
)

func live(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ready ejecuta los checks en paralelo, cada uno con ReadyTimeout. El detalle
// del error se registra en el log, no se devuelve.
func ready(cfg Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		res := make(map[string]string, len(cfg.Checks))
		var mu sync.Mutex
		var wg sync.WaitGroup
		ok := true
		for _, c := range cfg.Checks {
			wg.Go(func() {
				ctx, cancel := context.WithTimeout(r.Context(), cfg.ReadyTimeout)
				defer cancel()
				err := c.Fn(ctx)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					ok = false
					res[c.Name] = "fallo"
					cfg.Logger.WarnContext(r.Context(), "check de salud falló",
						slog.String("check", c.Name), slog.Any("error", err))
					return
				}
				res[c.Name] = "ok"
			})
		}
		wg.Wait()
		if !ok {
			problem.Write(w, r, problem.New(http.StatusServiceUnavailable, "Servicio no disponible.").
				With("checks", res))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "checks": res})
	}
}

// WriteJSON escribe v como JSON con el estado dado.
func WriteJSON(w http.ResponseWriter, status int, v any) { writeJSON(w, status, v) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
