package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/sygns13/sisventas-v2-libs-go/obs"
	"github.com/sygns13/sisventas-v2-libs-go/problem"
)

var spans = tracetest.NewSpanRecorder()

func TestMain(m *testing.M) {
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)))
	otel.SetTextMapPropagator(propagation.TraceContext{})
	os.Exit(m.Run())
}

// syncBuf es un buffer seguro para el log (el handler corre en otra goroutine).
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) lineas() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for l := range strings.SplitSeq(strings.TrimSpace(s.b.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

func servidor(t *testing.T, cfg Config, routes func(chi.Router)) (*httptest.Server, *syncBuf) {
	t.Helper()
	buf := &syncBuf{}
	cfg.Logger = obs.NewJSONLogger(buf, slog.LevelDebug)
	srv := httptest.NewServer(Handler(cfg, routes))
	t.Cleanup(srv.Close)
	return srv, buf
}

func leerProblema(t *testing.T, res *http.Response) problem.Problem {
	t.Helper()
	defer func() { _ = res.Body.Close() }()
	if ct := res.Header.Get("Content-Type"); ct != problem.ContentType {
		t.Fatalf("Content-Type = %q", ct)
	}
	var p problem.Problem
	if err := json.NewDecoder(res.Body).Decode(&p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSalud(t *testing.T) {
	var falla atomic.Bool
	falla.Store(true)
	srv, _ := servidor(t, Config{Checks: []Check{
		{Name: "bd", Fn: func(context.Context) error { return nil }},
		{Name: "nats", Fn: func(context.Context) error {
			if falla.Load() {
				return errors.New("nats://10.0.0.1 caído")
			}
			return nil
		}},
	}}, nil)

	res, _ := http.Get(srv.URL + "/health/live")
	if res.StatusCode != 200 {
		t.Fatalf("live = %d", res.StatusCode)
	}
	res, _ = http.Get(srv.URL + "/health/ready")
	if res.StatusCode != 503 {
		t.Fatalf("ready con fallo = %d", res.StatusCode)
	}
	p := leerProblema(t, res)
	if c := p.Extensions["checks"].(map[string]any); c["nats"] != "fallo" || c["bd"] != "ok" {
		t.Fatalf("checks: %v", c)
	}
	falla.Store(false)
	res, _ = http.Get(srv.URL + "/health/ready")
	if res.StatusCode != 200 {
		t.Fatalf("ready = %d", res.StatusCode)
	}
}

func TestReady_CheckLentoRespetaTimeout(t *testing.T) {
	srv, _ := servidor(t, Config{ReadyTimeout: 50 * time.Millisecond, Checks: []Check{
		{Name: "lento", Fn: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }},
	}}, nil)
	inicio := time.Now()
	res, _ := http.Get(srv.URL + "/health/ready")
	if res.StatusCode != 503 || time.Since(inicio) > 2*time.Second {
		t.Fatalf("status=%d dur=%s", res.StatusCode, time.Since(inicio))
	}
}

func TestRecover_500RFC9457(t *testing.T) {
	srv, buf := servidor(t, Config{}, func(r chi.Router) {
		r.Get("/boom", func(http.ResponseWriter, *http.Request) { panic("secreto interno") })
	})
	// problem.Write registra en slog.Default: se captura en el mismo buffer.
	prev := slog.Default()
	slog.SetDefault(obs.NewJSONLogger(buf, slog.LevelDebug))
	t.Cleanup(func() { slog.SetDefault(prev) })
	res, _ := http.Get(srv.URL + "/boom")
	if res.StatusCode != 500 {
		t.Fatalf("status = %d", res.StatusCode)
	}
	rid := res.Header.Get(HeaderRequestID)
	p := leerProblema(t, res)
	if strings.Contains(p.Detail, "secreto") || p.Extensions["request_id"] != rid || p.Instance != "/boom" {
		t.Fatalf("problema: %+v", p)
	}
	var vioAcceso bool
	errores := 0 // P-PLT-08: el pánico se registra una sola vez (sin contar el log de acceso)
	for _, l := range buf.lineas() {
		if l["level"] == "ERROR" && l["msg"] != "http" {
			errores++
			if l["msg"] != "panic en handler" {
				t.Fatalf("log de error inesperado: %v", l)
			}
		}
		vioAcceso = vioAcceso || (l["msg"] == "http" && l["status"] == float64(500))
	}
	if errores != 1 || !vioAcceso {
		t.Fatalf("logs: %v", buf.lineas())
	}
}

func TestNotFound_RFC9457(t *testing.T) {
	srv, _ := servidor(t, Config{}, nil)
	res, _ := http.Get(srv.URL + "/no-existe")
	if p := leerProblema(t, res); p.Status != 404 {
		t.Fatalf("%+v", p)
	}
}

func TestRequestID(t *testing.T) {
	var visto atomic.Value
	srv, _ := servidor(t, Config{}, func(r chi.Router) {
		r.Get("/x", func(w http.ResponseWriter, r *http.Request) { visto.Store(obs.RequestID(r.Context())) })
	})
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/x", nil)
	req.Header.Set(HeaderRequestID, "abc-123")
	res, _ := http.DefaultClient.Do(req)
	if res.Header.Get(HeaderRequestID) != "abc-123" || visto.Load() != "abc-123" {
		t.Fatalf("id válido no respetado: %q %v", res.Header.Get(HeaderRequestID), visto.Load())
	}
	req.Header.Set(HeaderRequestID, "malo <script>")
	res, _ = http.DefaultClient.Do(req)
	if g := res.Header.Get(HeaderRequestID); g == "" || strings.Contains(g, "script") {
		t.Fatalf("id inválido no reemplazado: %q", g)
	}
}

// Una petición cancelada por el cliente corta el handler (ADR-007).
func TestPeticionCanceladaCortaElHandler(t *testing.T) {
	entro := make(chan struct{})
	corto := make(chan error, 1)
	srv, buf := servidor(t, Config{}, func(r chi.Router) {
		r.Get("/lento", func(w http.ResponseWriter, r *http.Request) {
			close(entro)
			select {
			case <-r.Context().Done():
				corto <- r.Context().Err()
			case <-time.After(10 * time.Second):
				corto <- nil
			}
		})
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-entro; cancel() }()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/lento", nil)
	if _, err := http.DefaultClient.Do(req); !errors.Is(err, context.Canceled) {
		t.Fatalf("cliente: %v", err)
	}
	select {
	case err := <-corto:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("handler terminó sin cancelación: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("el handler no se cortó")
	}
	// el log de acceso registra 499
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		for _, l := range buf.lineas() {
			if l["msg"] == "http" && l["status"] == float64(499) {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("sin log 499: %v", buf.lineas())
}

// El deadline por petición (HandlerTimeout) corta el handler y responde 503.
func TestHandlerTimeout(t *testing.T) {
	srv, _ := servidor(t, Config{HandlerTimeout: 50 * time.Millisecond}, func(r chi.Router) {
		r.Get("/lento", func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
				w.WriteHeader(200)
			}
		})
	})
	inicio := time.Now()
	res, err := http.Get(srv.URL + "/lento")
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(inicio); d > 2*time.Second {
		t.Fatalf("tardó %s", d)
	}
	if p := leerProblema(t, res); p.Status != 503 {
		t.Fatalf("%+v", p)
	}
}

// traceparent entrante → tramo hijo, trace_id en el log y propagación saliente.
func TestTraceparent(t *testing.T) {
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	var tp atomic.Value
	abajo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tp.Store(r.Header.Get("traceparent"))
	}))
	defer abajo.Close()

	cli := NewClient(5 * time.Second)
	buf := &syncBuf{}
	srv := httptest.NewServer(Handler(Config{Logger: obs.NewJSONLogger(buf, slog.LevelDebug)}, func(r chi.Router) {
		r.Get("/api/x/{id}", func(w http.ResponseWriter, r *http.Request) {
			slog.New(obs.NewHandler(slog.NewJSONHandler(buf, nil))).InfoContext(r.Context(), "dentro")
			req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, abajo.URL, nil)
			res, err := cli.Do(req)
			if err != nil {
				problem.Write(w, r, err)
				return
			}
			_ = res.Body.Close()
			WriteJSON(w, 200, map[string]string{"id": chi.URLParam(r, "id")})
		})
	}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/x/7", nil)
	req.Header.Set("traceparent", "00-"+traceID+"-00f067aa0ba902b7-01")
	res, err := http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("res=%v err=%v", res, err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()

	salienteTP, _ := tp.Load().(string)
	if !strings.HasPrefix(salienteTP, "00-"+traceID+"-") {
		t.Fatalf("traceparent saliente = %q", salienteTP)
	}
	var enHandler, enAcceso bool
	for _, l := range buf.lineas() {
		if l["trace_id"] == traceID {
			enHandler = enHandler || l["msg"] == "dentro"
			enAcceso = enAcceso || l["msg"] == "http"
		}
	}
	if !enHandler || !enAcceso {
		t.Fatalf("trace_id ausente en logs: %v", buf.lineas())
	}
	var nombre bool
	for _, s := range spans.Ended() {
		if s.SpanContext().TraceID().String() == traceID && s.Name() == "GET /api/x/{id}" {
			nombre = true
		}
	}
	if !nombre {
		t.Fatal("no hay tramo 'GET /api/x/{id}' en la traza entrante")
	}
}

func TestServe_ApagadoOrdenado(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{Addr: ln.Addr().String()}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- Serve(ctx, srv, ln, time.Second) }()

	res, err := http.Get("http://" + ln.Addr().String() + "/health/live")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("res=%v err=%v", res, err)
	}
	_ = res.Body.Close()
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve no terminó")
	}
}

func TestConfig_Defaults(t *testing.T) {
	srv := NewServer(Config{}, nil)
	if srv.Addr != ":8080" || srv.ReadHeaderTimeout != 5*time.Second || srv.WriteTimeout != 30*time.Second {
		t.Fatalf("%+v", srv)
	}
}

// Handler que ignora el contexto: al terminar sin escribir, igual recibe 503.
func TestHandlerTimeout_HandlerIgnoraContexto(t *testing.T) {
	srv, _ := servidor(t, Config{HandlerTimeout: 50 * time.Millisecond}, func(r chi.Router) {
		r.Get("/terco", func(http.ResponseWriter, *http.Request) { time.Sleep(150 * time.Millisecond) })
	})
	res, err := http.Get(srv.URL + "/terco")
	if err != nil {
		t.Fatal(err)
	}
	if p := leerProblema(t, res); p.Status != 503 {
		t.Fatalf("%+v", p)
	}
}

func TestConfig_HandlerTimeoutSeAjustaAWriteTimeout(t *testing.T) {
	buf := &syncBuf{}
	c := Config{WriteTimeout: 10 * time.Second, HandlerTimeout: 20 * time.Second,
		Logger: obs.NewJSONLogger(buf, slog.LevelInfo)}.withDefaults()
	if c.HandlerTimeout != 9*time.Second {
		t.Fatalf("HandlerTimeout = %s", c.HandlerTimeout)
	}
	if l := buf.lineas(); len(l) != 1 || l[0]["level"] != "WARN" {
		t.Fatalf("aviso: %v", l)
	}
}

// Vencido el plazo de apagado, se cancelan los handlers en curso.
func TestServe_PlazoVencidoCancelaHandlers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entro := make(chan struct{})
	corto := make(chan error, 1)
	srv := NewServer(Config{}, func(r chi.Router) {
		r.Get("/largo", func(w http.ResponseWriter, r *http.Request) {
			close(entro)
			<-r.Context().Done()
			corto <- r.Context().Err()
		})
	})
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- Serve(ctx, srv, ln, 100*time.Millisecond) }()
	go func() {
		res, err := http.Get("http://" + ln.Addr().String() + "/largo")
		if err == nil {
			_ = res.Body.Close()
		}
	}()
	<-entro
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Serve = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve no terminó tras el plazo")
	}
	select {
	case err := <-corto:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("handler: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("el handler no se canceló")
	}
}

// El log de acceso registra la ruta, no el path (puede llevar DNI/RUC).
func TestLogAcceso_SinPathConRuta(t *testing.T) {
	srv, buf := servidor(t, Config{}, func(r chi.Router) {
		r.Get("/clientes/dni/{dni}", func(http.ResponseWriter, *http.Request) {})
	})
	for _, p := range []string{"/clientes/dni/12345678", "/otro/87654321"} {
		res, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
	}
	var conRuta, sinRuta bool
	for _, l := range buf.lineas() {
		if l["msg"] != "http" {
			continue
		}
		if l["route"] == "/clientes/dni/{dni}" {
			conRuta = l["path"] == nil
		}
		if l["route"] == "" {
			sinRuta = l["path"] == "/otro/87654321"
		}
	}
	if !conRuta || !sinRuta {
		t.Fatalf("logs: %v", buf.lineas())
	}
}
