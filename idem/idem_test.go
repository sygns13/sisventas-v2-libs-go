package idem_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sygns13/sisventas-v2-libs-go/datos"
	"github.com/sygns13/sisventas-v2-libs-go/httpx"
	"github.com/sygns13/sisventas-v2-libs-go/idem"
	"github.com/sygns13/sisventas-v2-libs-go/tenant"
	"github.com/sygns13/sisventas-v2-libs-go/testkit"
)

// app es un servicio de prueba con rutas envueltas en idem. El tenant sale
// de la cabecera X-Tenant (en lugar de auth, que llega en 02 T5).
type app struct {
	srv         *httptest.Server
	pool        *pgxpool.Pool
	ejecuciones atomic.Int32
	liberar     chan struct{} // /lento espera aquí
}

func nuevaApp(t *testing.T, cfg httpx.Config) *app {
	t.Helper()
	bd := testkit.Postgres(t).BD(t)
	bd.Migrar(t, nil)
	a := &app{pool: testkit.Pool(t, bd.App), liberar: make(chan struct{})}
	cfg.Logger = slog.New(slog.DiscardHandler) // el pánico de prueba no ensucia la salida
	h := httpx.Handler(cfg, func(r chi.Router) {
		r.Route("/api/x", func(r chi.Router) {
			r.Use(func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if id, err := uuid.Parse(r.Header.Get("X-Tenant")); err == nil {
						r = r.WithContext(tenant.With(r.Context(), id))
					}
					next.ServeHTTP(w, r)
				})
			})
			r.Use(idem.Middleware(a.pool, idem.Opciones{}))
			r.Post("/cosas", func(w http.ResponseWriter, r *http.Request) {
				n := a.ejecuciones.Add(1)
				cuerpo, _ := io.ReadAll(r.Body)
				w.Header().Set("Location", "/api/x/cosas/"+strconv.Itoa(int(n)))
				w.Header().Set("X-Efimera", strconv.Itoa(int(n))) // no se guarda
				httpx.WriteJSON(w, http.StatusCreated, map[string]any{"n": n, "eco": string(cuerpo)})
			})
			r.Post("/conflicto", func(w http.ResponseWriter, r *http.Request) {
				a.ejecuciones.Add(1)
				http.Error(w, "total cambió", http.StatusConflict)
			})
			r.Post("/falla", func(w http.ResponseWriter, r *http.Request) {
				a.ejecuciones.Add(1)
				http.Error(w, "caída", http.StatusInternalServerError)
			})
			r.Post("/panico", func(http.ResponseWriter, *http.Request) {
				a.ejecuciones.Add(1)
				panic("boom")
			})
			r.Post("/grande", func(w http.ResponseWriter, r *http.Request) {
				n := a.ejecuciones.Add(1)
				w.Header().Set("Location", "/api/x/grandes/"+strconv.Itoa(int(n)))
				w.Header().Set("Content-Type", "application/octet-stream")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write(bytes.Repeat([]byte("x"), 1<<20+1)) // > MaxRespuesta por defecto
			})
			r.Post("/lento", func(w http.ResponseWriter, r *http.Request) {
				a.ejecuciones.Add(1)
				select {
				case <-a.liberar:
					w.WriteHeader(http.StatusAccepted)
				case <-r.Context().Done(): // sin escribir nada
				}
			})
		})
	})
	a.srv = httptest.NewServer(h)
	t.Cleanup(a.srv.Close)
	return a
}

type respuesta struct {
	estado int
	cuerpo string
	cab    http.Header
}

func (a *app) post(t *testing.T, ruta, clave, cuerpo string, tid uuid.UUID) respuesta {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, a.srv.URL+ruta, strings.NewReader(cuerpo))
	if clave != "" {
		req.Header.Set(idem.Cabecera, clave)
	}
	if tid != uuid.Nil {
		req.Header.Set("X-Tenant", tid.String())
	}
	res, err := a.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return respuesta{estado: res.StatusCode, cuerpo: string(b), cab: res.Header}
}

func clave() string { return uuid.Must(uuid.NewV7()).String() }

var tA, tB = testkit.TenantA, testkit.TenantB

// Terminado cuando: el middleware Idempotency-Key devuelve la misma
// respuesta ante un reintento.
func TestIdem_RepiteLaRespuesta(t *testing.T) {
	a := nuevaApp(t, httpx.Config{})
	k := clave()
	r1 := a.post(t, "/api/x/cosas", k, `{"a":1}`, tA)
	r2 := a.post(t, "/api/x/cosas", k, `{"a":1}`, tA)
	if r1.estado != http.StatusCreated || r2.estado != r1.estado || r2.cuerpo != r1.cuerpo {
		t.Fatalf("1ª %d %q; 2ª %d %q", r1.estado, r1.cuerpo, r2.estado, r2.cuerpo)
	}
	for _, c := range []string{"Location", "Content-Type"} {
		if r2.cab.Get(c) != r1.cab.Get(c) {
			t.Fatalf("%s: %q ≠ %q", c, r2.cab.Get(c), r1.cab.Get(c))
		}
	}
	if r1.cab.Get(idem.CabeceraRepetida) != "" || r2.cab.Get(idem.CabeceraRepetida) != "true" {
		t.Fatalf("Idempotent-Replayed: %q, %q", r1.cab.Get(idem.CabeceraRepetida), r2.cab.Get(idem.CabeceraRepetida))
	}
	if r2.cab.Get("X-Efimera") != "" {
		t.Fatal("se repitió una cabecera que no se guarda")
	}
	if n := a.ejecuciones.Load(); n != 1 {
		t.Fatalf("el comando se ejecutó %d veces", n)
	}
	// Clave como sf-string ("…") del borrador IETF: es la misma clave.
	if r3 := a.post(t, "/api/x/cosas", `"`+k+`"`, `{"a":1}`, tA); r3.cuerpo != r1.cuerpo || a.ejecuciones.Load() != 1 {
		t.Fatalf("clave entre comillas: %d %q", r3.estado, r3.cuerpo)
	}
	// Los 4xx también se guardan.
	k2 := clave()
	c1, c2 := a.post(t, "/api/x/conflicto", k2, "", tA), a.post(t, "/api/x/conflicto", k2, "", tA)
	if c1.estado != http.StatusConflict || c2.estado != http.StatusConflict || c2.cab.Get(idem.CabeceraRepetida) != "true" || a.ejecuciones.Load() != 2 {
		t.Fatalf("4xx: %d, %d, ejecuciones %d", c1.estado, c2.estado, a.ejecuciones.Load())
	}
}

// R88: una respuesta mayor que MaxRespuesta se guarda sin cuerpo; el
// reintento no vuelve a ejecutar el comando.
func TestIdem_RespuestaGrande(t *testing.T) {
	a := nuevaApp(t, httpx.Config{})
	k := clave()
	r1 := a.post(t, "/api/x/grande", k, "", tA)
	r2 := a.post(t, "/api/x/grande", k, "", tA)
	if r1.estado != http.StatusCreated || len(r1.cuerpo) != 1<<20+1 {
		t.Fatalf("1ª: %d, %d bytes", r1.estado, len(r1.cuerpo))
	}
	if r2.estado != http.StatusCreated || r2.cuerpo != "" || r2.cab.Get(idem.CabeceraRepetida) != "true" ||
		r2.cab.Get("Location") != r1.cab.Get("Location") || r2.cab.Get("Content-Type") != "" {
		t.Fatalf("2ª: %d, %d bytes, %v", r2.estado, len(r2.cuerpo), r2.cab)
	}
	if n := a.ejecuciones.Load(); n != 1 {
		t.Fatalf("el comando se ejecutó %d veces", n)
	}
}

// Un cuerpo de petición mayor que MaxCuerpo → 413, sin reservar la clave.
func TestIdem_CuerpoGrande(t *testing.T) {
	a := nuevaApp(t, httpx.Config{})
	k := clave()
	if r := a.post(t, "/api/x/cosas", k, strings.Repeat("x", 1<<20+1), tA); r.estado != http.StatusRequestEntityTooLarge {
		t.Fatalf("cuerpo grande: %d %s", r.estado, r.cuerpo)
	}
	if r := a.post(t, "/api/x/cosas", k, "{}", tA); r.estado != http.StatusCreated || r.cab.Get(idem.CabeceraRepetida) != "" {
		t.Fatalf("misma clave tras 413: %d %v", r.estado, r.cab)
	}
	if n := a.ejecuciones.Load(); n != 1 {
		t.Fatalf("ejecuciones: %d", n)
	}
}

func TestIdem_ClaveInvalida(t *testing.T) {
	a := nuevaApp(t, httpx.Config{})
	for _, k := range []string{"", strings.Repeat("x", 256), "con\ttab", "ñandú"} {
		if r := a.post(t, "/api/x/cosas", k, "{}", tA); r.estado != http.StatusBadRequest {
			t.Fatalf("clave %q: %d", k, r.estado)
		}
	}
	if a.ejecuciones.Load() != 0 {
		t.Fatal("se ejecutó sin clave válida")
	}
}

func TestIdem_OtraPeticionConLaMismaClave(t *testing.T) {
	a := nuevaApp(t, httpx.Config{})
	k := clave()
	a.post(t, "/api/x/cosas", k, `{"a":1}`, tA)
	if r := a.post(t, "/api/x/cosas", k, `{"a":2}`, tA); r.estado != http.StatusUnprocessableEntity {
		t.Fatalf("otro cuerpo: %d %s", r.estado, r.cuerpo)
	}
	if r := a.post(t, "/api/x/conflicto", k, `{"a":1}`, tA); r.estado != http.StatusUnprocessableEntity {
		t.Fatalf("otra ruta: %d %s", r.estado, r.cuerpo)
	}
	if a.ejecuciones.Load() != 1 {
		t.Fatalf("ejecuciones: %d", a.ejecuciones.Load())
	}
}

func TestIdem_EnCurso(t *testing.T) {
	a := nuevaApp(t, httpx.Config{})
	k := clave()
	primera := make(chan respuesta, 1)
	go func() { primera <- a.post(t, "/api/x/lento", k, "", tA) }()
	for a.ejecuciones.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if r := a.post(t, "/api/x/lento", k, "", tA); r.estado != http.StatusConflict {
		t.Fatalf("en curso: %d %s", r.estado, r.cuerpo)
	}
	close(a.liberar)
	if r := <-primera; r.estado != http.StatusAccepted {
		t.Fatalf("primera: %d", r.estado)
	}
	if r := a.post(t, "/api/x/lento", k, "", tA); r.estado != http.StatusAccepted || r.cab.Get(idem.CabeceraRepetida) != "true" {
		t.Fatalf("tras terminar: %d %v", r.estado, r.cab)
	}
	if a.ejecuciones.Load() != 1 {
		t.Fatalf("ejecuciones: %d", a.ejecuciones.Load())
	}
}

// 5xx, pánico y petición cancelada sin respuesta liberan la clave: el
// reintento vuelve a ejecutar.
func TestIdem_LiberaLaClave(t *testing.T) {
	a := nuevaApp(t, httpx.Config{HandlerTimeout: 300 * time.Millisecond})
	for _, ruta := range []string{"/api/x/falla", "/api/x/panico", "/api/x/lento"} {
		k := clave()
		antes := a.ejecuciones.Load()
		r1 := a.post(t, ruta, k, "", tA)
		r2 := a.post(t, ruta, k, "", tA)
		if r1.estado < 500 || r2.estado < 500 || r2.cab.Get(idem.CabeceraRepetida) != "" || a.ejecuciones.Load()-antes != 2 {
			t.Fatalf("%s: %d, %d; ejecuciones %d", ruta, r1.estado, r2.estado, a.ejecuciones.Load()-antes)
		}
	}
}

func TestIdem_PorTenant(t *testing.T) {
	a := nuevaApp(t, httpx.Config{})
	k := clave()
	rA := a.post(t, "/api/x/cosas", k, "{}", tA)
	rB := a.post(t, "/api/x/cosas", k, "{}", tB)
	if rA.estado != http.StatusCreated || rB.estado != http.StatusCreated || rB.cab.Get(idem.CabeceraRepetida) != "" || a.ejecuciones.Load() != 2 {
		t.Fatalf("A %d, B %d (%v)", rA.estado, rB.estado, rB.cab)
	}
	if r := a.post(t, "/api/x/cosas", k, "{}", uuid.Nil); r.estado != http.StatusInternalServerError {
		t.Fatalf("sin tenant: %d", r.estado)
	}
}

func TestIdem_ClaveVencida(t *testing.T) {
	a := nuevaApp(t, httpx.Config{})
	k := clave()
	a.post(t, "/api/x/cosas", k, "{}", tA)
	ctx := tenant.With(context.Background(), tA)
	err := datos.InTenantTx(ctx, a.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE idempotencia SET creado_en = now() - interval '25 hours'")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := a.post(t, "/api/x/cosas", k, `{"otro":true}`, tA); r.estado != http.StatusCreated || r.cab.Get(idem.CabeceraRepetida) != "" || a.ejecuciones.Load() != 2 {
		t.Fatalf("vencida: %d %v", r.estado, r.cab)
	}
}

// Reintentos simultáneos: el comando se ejecuta una sola vez.
func TestIdem_Concurrente(t *testing.T) {
	a := nuevaApp(t, httpx.Config{})
	k := clave()
	var wg sync.WaitGroup
	var mu sync.Mutex
	estados := map[int]int{}
	for range 10 {
		wg.Go(func() {
			r := a.post(t, "/api/x/cosas", k, "{}", tA)
			mu.Lock()
			estados[r.estado]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if a.ejecuciones.Load() != 1 || estados[http.StatusCreated]+estados[http.StatusConflict] != 10 {
		t.Fatalf("ejecuciones %d, estados %v", a.ejecuciones.Load(), estados)
	}
}
