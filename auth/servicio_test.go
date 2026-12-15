package auth_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
	"github.com/sygns13/sisventas-v2-libs-go/auth/testkit"
	"github.com/sygns13/sisventas-v2-libs-go/config"
)

func tokenSource(t *testing.T, idp *testkit.IdP) *auth.TokenSource {
	t.Helper()
	idp.RegistrarCliente("svc-facturacion", "secreto-de-prueba")
	ts, err := auth.NuevoTokenSource(auth.ConfigServicio{
		TokenURL: idp.TokenURL(), ClientID: "svc-facturacion", ClientSecret: "secreto-de-prueba", Margen: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	return ts
}

func TestTokenSource_CacheHastaMargen(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	ts := tokenSource(t, idp)
	v := nuevoVerificador(t, idp)

	tok, err := ts.Token(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p, err := v.Verify(t.Context(), tok)
	if err != nil || !p.Servicio || p.Cliente != "svc-facturacion" {
		t.Fatalf("%+v %v", p, err)
	}
	for range 5 {
		if t2, _ := ts.Token(t.Context()); t2 != tok {
			t.Fatal("no usó la caché")
		}
	}
	if n := idp.PeticionesToken(); n != 1 {
		t.Fatalf("pedidos %d", n)
	}
	// A 9 min 30 s (vida 10 min, margen 60 s) se renueva.
	auth.FijarRelojTS(ts, func() time.Time { return time.Now().Add(9*time.Minute + 30*time.Second) })
	if _, err := ts.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := idp.PeticionesToken(); n != 2 {
		t.Fatalf("pedidos %d, se esperaba renovación", n)
	}
}

func TestTokenSource_Concurrente(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	ts := tokenSource(t, idp)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := ts.Token(context.Background()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := idp.PeticionesToken(); n != 1 {
		t.Fatalf("pedidos %d, se esperaba 1", n)
	}
}

func TestTokenSource_Errores(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	tokenSource(t, idp)
	malo, err := auth.NuevoTokenSource(auth.ConfigServicio{TokenURL: idp.TokenURL(), ClientID: "svc-facturacion", ClientSecret: "otro"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := malo.Token(t.Context()); err == nil {
		t.Fatal("secreto incorrecto debía fallar")
	}
	for _, cfg := range []auth.ConfigServicio{
		{ClientID: "a", ClientSecret: "b"},
		{TokenURL: "http://x", ClientSecret: "b"},
		{TokenURL: "http://x", ClientID: "a"},
		{TokenURL: "http://x", ClientID: "a", ClientSecret: "b", Margen: -time.Second},
	} {
		if _, err := auth.NuevoTokenSource(cfg); err == nil {
			t.Errorf("config %+v debía fallar", cfg)
		}
	}
}

func TestTokenSource_RespetaContexto(t *testing.T) {
	bloqueo := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-bloqueo }))
	t.Cleanup(func() { close(bloqueo); srv.Close() })
	ts, err := auth.NuevoTokenSource(auth.ConfigServicio{TokenURL: srv.URL, ClientID: "a", ClientSecret: "b", Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if _, err := ts.Token(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v", err)
	}
}

func TestTokenSource_SinExpiresIn_NoCachea(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"t","token_type":"Bearer"}`)
	}))
	t.Cleanup(srv.Close)
	ts, err := auth.NuevoTokenSource(auth.ConfigServicio{TokenURL: srv.URL, ClientID: "a", ClientSecret: "b"})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if tok, err := ts.Token(t.Context()); err != nil || tok != "t" {
			t.Fatal(tok, err)
		}
	}
	if n.Load() != 2 {
		t.Fatalf("pedidos %d", n.Load())
	}
}

func TestConfigServicio_DesdeEntorno(t *testing.T) {
	env := map[string]string{
		"SV_IDP_TOKEN_URL":     "http://keycloak:8080/realms/sisventas/protocol/openid-connect/token",
		"SV_IDP_CLIENT_ID":     "svc-facturacion",
		"SV_IDP_CLIENT_SECRET": "x",
	}
	cfg, err := config.LoadFrom[auth.ConfigServicio]("SV_IDP", func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Margen != time.Minute || cfg.Timeout != 10*time.Second || cfg.ClientID != "svc-facturacion" {
		t.Fatalf("%+v", cfg)
	}
}

type fuenteFija struct {
	tok string
	err error
}

func (f fuenteFija) Token(context.Context) (string, error) { return f.tok, f.err }

func TestTransport(t *testing.T) {
	var visto string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { visto = r.Header.Get("Authorization") }))
	t.Cleanup(srv.Close)

	cli := &http.Client{Transport: auth.Transport(fuenteFija{tok: "abc"}, nil)}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	res, err := cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if visto != "Bearer abc" || req.Header.Get("Authorization") != "" {
		t.Fatalf("visto %q; la petición original no debe cambiar", visto)
	}

	falla := &http.Client{Transport: auth.Transport(fuenteFija{err: errors.New("sin token")}, http.DefaultTransport)}
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, strings.NewReader("x"))
	if _, err := falla.Do(req); err == nil || !strings.Contains(err.Error(), "sin token") {
		t.Fatalf("err %v", err)
	}
}
