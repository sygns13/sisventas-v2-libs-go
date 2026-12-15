package testkit_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
	"github.com/sygns13/sisventas-v2-libs-go/auth/testkit"
	"github.com/sygns13/sisventas-v2-libs-go/tenant"
)

var politica = []byte(`
roles:
  empresa-admin: [ventas:anular, ventas:leer]
  vendedor: [ventas:leer]
servicios:
  svc-facturacion: [organizacion:leer-emisor]
`)

func verificador(t *testing.T, idp *testkit.IdP) auth.Verifier {
	t.Helper()
	cfg := idp.Config()
	p, err := auth.ParsePolitica(politica)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Politica = p
	cfg.Logger = slog.New(slog.DiscardHandler)
	v, err := auth.NewVerifier(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Servicio de ejemplo: ventas por tenant; cada tenant solo ve las suyas.
func handlerVentas(v auth.Verifier) http.Handler {
	ventas := map[string]string{"v-a": testkit.TenantA.String()}
	r := chi.NewRouter()
	r.Use(auth.HTTPMiddleware(v))
	r.With(auth.Require("ventas:anular")).Post("/ventas/{id}/anular", func(w http.ResponseWriter, r *http.Request) {
		id, _ := tenant.From(r.Context())
		if ventas[chi.URLParam(r, "id")] != id.String() {
			w.WriteHeader(http.StatusNotFound) // RLS: la venta de otro tenant "no existe"
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return r
}

func TestSuite_HTTP(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	h := handlerVentas(verificador(t, idp))
	testkit.Suite{
		IdP:        idp,
		Llamar:     testkit.LlamadaHTTP(h, http.MethodPost, "/ventas/v-a/anular"),
		Valido:     idp.Usuario(testkit.TenantA, "empresa-admin"),
		SinPermiso: idp.Usuario(testkit.TenantA, "vendedor"),
		TenantCruzado: func(t *testing.T, token string) {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "/ventas/v-a/anular", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("tenant cruzado: %d, se esperaba 404", rec.Code)
			}
		},
	}.Ejecutar(t)
}

func TestSuite_Borde(t *testing.T) {
	// Como authz: solo autentica; platform-admin pasa.
	idp := testkit.NuevoIdP(t)
	h := auth.HTTPMiddleware(verificador(t, idp))(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	testkit.Suite{
		IdP:                idp,
		Llamar:             testkit.LlamadaHTTP(h, http.MethodGet, "/verify"),
		Valido:             idp.Usuario(testkit.TenantB, "vendedor"),
		PlataformaAceptada: true,
	}.Ejecutar(t)
}

func TestSuite_GRPC_Servicio(t *testing.T) {
	// gRPC de servicio a servicio (design §6.3): solo svc-facturacion.
	idp := testkit.NuevoIdP(t)
	v := verificador(t, idp)
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(grpc.ChainUnaryInterceptor(auth.UnaryServerInterceptor(v),
		func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
			if err := auth.AutorizarGRPC(ctx, "organizacion:leer-emisor"); err != nil {
				return nil, err
			}
			return h(ctx, req)
		}))
	healthpb.RegisterHealthServer(srv, health.NewServer())
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	cc, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	cli := healthpb.NewHealthClient(cc)

	testkit.Suite{
		IdP: idp,
		Llamar: testkit.LlamadaGRPC(func(ctx context.Context) error {
			_, err := cli.Check(ctx, &healthpb.HealthCheckRequest{})
			return err
		}),
		Valido:     idp.Servicio("svc-facturacion"),
		SinPermiso: idp.Servicio("svc-reportes"),
	}.Ejecutar(t)
}

func TestLlamadas_Resultados(t *testing.T) {
	estados := map[int]testkit.Resultado{200: testkit.Aceptado, 404: testkit.Aceptado, 403: testkit.Prohibido, 500: testkit.ErrorServidor}
	for est, want := range estados {
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(est) })
		if got := testkit.LlamadaHTTP(h, "GET", "/")(t, "x"); got != want {
			t.Errorf("HTTP %d → %v, want %v", est, got, want)
		}
	}
	codigos := map[codes.Code]testkit.Resultado{
		codes.OK: testkit.Aceptado, codes.NotFound: testkit.Aceptado, codes.Unauthenticated: testkit.NoAutenticado,
		codes.PermissionDenied: testkit.Prohibido, codes.Unavailable: testkit.ErrorServidor,
	}
	for c, want := range codigos {
		ll := testkit.LlamadaGRPC(func(context.Context) error { return status.Error(c, "x") })
		if got := ll(t, ""); got != want {
			t.Errorf("gRPC %v → %v, want %v", c, got, want)
		}
	}
	for r, s := range map[testkit.Resultado]string{testkit.Aceptado: "Aceptado", testkit.NoAutenticado: "NoAutenticado",
		testkit.Prohibido: "Prohibido", testkit.ErrorServidor: "ErrorServidor", 0: "?"} {
		if r.String() != s {
			t.Errorf("%d.String() = %q", r, r.String())
		}
	}
}

func TestIdP_TokenYUtilidades(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	idp.RegistrarCliente("svc-x", "s3")
	pedir := func(form url.Values, basic bool) int {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, idp.TokenURL(), strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if basic {
			req.SetBasicAuth(form.Get("client_id"), form.Get("client_secret"))
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		return res.StatusCode
	}
	ok := url.Values{"grant_type": {"client_credentials"}, "client_id": {"svc-x"}, "client_secret": {"s3"}}
	if c := pedir(ok, false); c != 200 {
		t.Fatalf("form: %d", c)
	}
	if c := pedir(ok, true); c != 200 {
		t.Fatalf("basic: %d", c)
	}
	malo := url.Values{"grant_type": {"client_credentials"}, "client_id": {"svc-x"}, "client_secret": {"no"}}
	if c := pedir(malo, false); c != 401 {
		t.Fatalf("secreto malo: %d", c)
	}
	idp.Caer(true)
	if c := pedir(ok, false); c != 503 {
		t.Fatalf("caído: %d", c)
	}
	res, err := http.Get(idp.Issuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != 503 {
		t.Fatalf("discovery caída: %d", res.StatusCode)
	}
	if !strings.Contains(idp.String(), idp.KIDActivo()) || !strings.HasPrefix(idp.Issuer, idp.URL()) {
		t.Fatal("String/URL")
	}
	if c := (testkit.Claims(nil)).Con("a", 1); c["a"] != 1 {
		t.Fatal("Con sobre nil")
	}
}

func TestIdP_RotarYRetirar(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	v := verificador(t, idp)
	viejo := idp.KIDActivo()
	tokViejo := idp.Firmar(idp.Usuario(testkit.TenantA, "vendedor"))
	idp.Rotar("RS256")
	idp.Retirar(viejo)
	antes := idp.PeticionesJWKS()
	// El verificador aún tiene la clave vieja en caché; la nueva la descarga.
	if _, err := v.Verify(t.Context(), idp.Firmar(idp.Usuario(testkit.TenantA, "vendedor"))); err != nil {
		t.Fatal(err)
	}
	if idp.PeticionesJWKS() != antes+1 {
		t.Fatalf("peticiones JWKS %d → %d", antes, idp.PeticionesJWKS())
	}
	// Tras el refresco, la retirada ya no está.
	if _, err := v.Verify(t.Context(), tokViejo); err == nil {
		t.Fatal("clave retirada aceptada")
	}
	if idp.PeticionesToken() != 0 {
		t.Fatal("PeticionesToken")
	}
}
