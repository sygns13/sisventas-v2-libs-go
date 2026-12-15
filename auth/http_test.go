package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
	"github.com/sygns13/sisventas-v2-libs-go/auth/testkit"
	"github.com/sygns13/sisventas-v2-libs-go/problem"
	"github.com/sygns13/sisventas-v2-libs-go/tenant"
)

func servir(h http.Handler, token string, cab ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(cab); i += 2 {
		req.Header.Set(cab[i], cab[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func leerProblem(t *testing.T, rec *httptest.ResponseRecorder) problem.Problem {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); ct != problem.ContentType {
		t.Fatalf("Content-Type %q", ct)
	}
	var p problem.Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHTTPMiddleware(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp)
	var visto auth.Principal
	var tenantCtx uuid.UUID
	h := auth.HTTPMiddleware(v)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visto, _ = auth.FromContext(r.Context())
		tenantCtx, _ = tenant.From(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := servir(h, idp.Firmar(idp.Usuario(testkit.TenantA, "vendedor")))
	if rec.Code != http.StatusNoContent || visto.TenantID != testkit.TenantA || tenantCtx != testkit.TenantA {
		t.Fatalf("válido: %d %+v %v", rec.Code, visto, tenantCtx)
	}

	casos := []struct {
		nombre, token, auth string
		estado              int
		www                 string
	}{
		{"sin_token", "", "", 401, `Bearer realm="sisventas"`},
		{"basic", "", "Basic dXNlcjpwYXNz", 401, `error="invalid_token"`},
		{"vencido", idp.Firmar(idp.Usuario(testkit.TenantA).Vence(timeHace(t, 120))), "", 401, `error_description="token vencido"`},
		{"invalido", "abc.def.ghi", "", 401, `error="invalid_token"`},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			var rec *httptest.ResponseRecorder
			if c.auth != "" {
				rec = servir(h, "", "Authorization", c.auth)
			} else {
				rec = servir(h, c.token)
			}
			if rec.Code != c.estado || !strings.Contains(rec.Header().Get("WWW-Authenticate"), c.www) {
				t.Fatalf("%d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
			}
			if p := leerProblem(t, rec); p.Status != c.estado || p.Detail == "" {
				t.Fatalf("problem: %+v", p)
			}
		})
	}
}

func TestHTTPMiddleware_SinJWKS_503(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	idp.Caer(true)
	v := nuevoVerificador(t, idp)
	h := auth.HTTPMiddleware(v)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("no debía llegar") }))
	rec := servir(h, idp.Firmar(idp.Usuario(testkit.TenantA)))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("%d", rec.Code)
	}
}

func TestHTTPMiddleware_XTenantIdDistinto(t *testing.T) {
	// H-IDN-03: se usa el tenant del token y se registra el incidente.
	var buf bytes.Buffer
	anterior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(anterior) })

	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp)
	var tenantCtx uuid.UUID
	h := auth.HTTPMiddleware(v)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		tenantCtx, _ = tenant.From(r.Context())
	}))
	tok := idp.Firmar(idp.Usuario(testkit.TenantA, "vendedor"))

	servir(h, tok, auth.HeaderTenantID, testkit.TenantA.String())
	if strings.Contains(buf.String(), "X-Tenant-Id distinto") {
		t.Fatal("registró incidente con la misma empresa")
	}
	servir(h, tok, auth.HeaderTenantID, testkit.TenantB.String())
	if tenantCtx != testkit.TenantA {
		t.Fatalf("tenant del contexto %v, debía ser el del token", tenantCtx)
	}
	if !strings.Contains(buf.String(), "X-Tenant-Id distinto") || !strings.Contains(buf.String(), testkit.TenantB.String()) {
		t.Fatalf("sin incidente en el log: %s", buf.String())
	}
}

func TestRequire(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp)
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	h := auth.HTTPMiddleware(v)(auth.Require("catalogo:leer", "ventas:anular")(ok))

	casos := []struct {
		nombre string
		token  string
		estado int
	}{
		{"admin", idp.Firmar(idp.Usuario(testkit.TenantA, "empresa-admin")), 204},
		{"vendedor_sin_anular", idp.Firmar(idp.Usuario(testkit.TenantA, "vendedor")), 403},
		{"platform_admin", idp.Firmar(idp.Plataforma()), 403},
		{"servicio_sin_permiso", idp.Firmar(idp.Servicio("svc-ventas")), 403},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			rec := servir(h, c.token)
			if rec.Code != c.estado {
				t.Fatalf("%d, se esperaba %d", rec.Code, c.estado)
			}
			if c.estado == 403 {
				if p := leerProblem(t, rec); p.Status != 403 {
					t.Fatalf("%+v", p)
				}
				if !strings.Contains(rec.Header().Get("WWW-Authenticate"), "insufficient_scope") {
					t.Fatal("sin insufficient_scope")
				}
			}
		})
	}

	// Servicio con el permiso por azp.
	hs := auth.HTTPMiddleware(v)(auth.Require("catalogo:leer")(ok))
	if rec := servir(hs, idp.Firmar(idp.Servicio("svc-ventas"))); rec.Code != 204 {
		t.Fatalf("servicio: %d", rec.Code)
	}
	// Require sin HTTPMiddleware: 401.
	if rec := servir(auth.Require()(ok), ""); rec.Code != 401 {
		t.Fatalf("sin principal: %d", rec.Code)
	}
}

func TestAutorizar(t *testing.T) {
	ctx := context.Background()
	if err := auth.Autorizar(ctx); !errors.Is(err, auth.ErrSinPrincipal) {
		t.Fatal(err)
	}
	usuario := auth.NewContext(ctx, auth.Principal{Sub: "u", TenantID: testkit.TenantA, Permisos: []string{"a:b"}})
	if err := auth.Autorizar(usuario, "a:b"); err != nil {
		t.Fatal(err)
	}
	if err := auth.Autorizar(usuario, "a:b", "c:d"); !errors.Is(err, auth.ErrPermiso) {
		t.Fatal(err)
	}
	if err := auth.Autorizar(auth.NewContext(ctx, auth.Principal{Sub: "p", Roles: []string{auth.RolPlataforma}})); !errors.Is(err, auth.ErrSinEmpresa) {
		t.Fatal(err)
	}
}

func TestConTenantDeServicio(t *testing.T) {
	ctx := context.Background()
	if _, err := auth.ConTenantDeServicio(ctx, testkit.TenantA); !errors.Is(err, auth.ErrSinPrincipal) {
		t.Fatal(err)
	}
	usuario := auth.NewContext(ctx, auth.Principal{Sub: "u", TenantID: testkit.TenantA})
	if _, err := auth.ConTenantDeServicio(usuario, testkit.TenantB); !errors.Is(err, auth.ErrNoServicio) {
		t.Fatalf("un usuario no elige su tenant: %v", err)
	}
	svc := auth.NewContext(ctx, auth.Principal{Sub: "s", Servicio: true, Cliente: "svc-facturacion"})
	if _, ok := tenant.From(svc); ok {
		t.Fatal("servicio sin tenant hasta indicarlo")
	}
	if _, err := auth.ConTenantDeServicio(svc, uuid.Nil); !errors.Is(err, auth.ErrTenant) {
		t.Fatal(err)
	}
	c2, err := auth.ConTenantDeServicio(svc, testkit.TenantB)
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := tenant.From(c2); id != testkit.TenantB {
		t.Fatalf("tenant %v", id)
	}
}

func TestExtraerBearer(t *testing.T) {
	casos := map[string]error{
		"Bearer abc":   nil,
		"bearer abc":   nil,
		"BEARER  abc ": nil,
		"":             auth.ErrSinToken,
		"Bearer":       auth.ErrMalFormado,
		"Bearer   ":    auth.ErrMalFormado,
		"Basic abc":    auth.ErrMalFormado,
		"abc":          auth.ErrMalFormado,
	}
	for h, want := range casos {
		tok, err := auth.ExtraerBearer(h)
		if !errors.Is(err, want) || (want == nil && tok != "abc") {
			t.Errorf("%q → %q, %v", h, tok, err)
		}
	}
}

func TestPolitica(t *testing.T) {
	p := politica(t)
	if p == nil {
		t.Fatal("nil")
	}
	errores := map[string]string{
		"campo_desconocido": "roles: {}\notro: 1\n",
		"permiso_mal":       "roles:\n  vendedor: [Catalogo]\n",
		"rol_mal":           "roles:\n  Vendedor: [a:b]\n",
		"servicio_sin_svc":  "servicios:\n  ventas: [a:b]\n",
		"no_yaml":           "roles: [",
	}
	for nombre, doc := range errores {
		t.Run(nombre, func(t *testing.T) {
			if _, err := auth.ParsePolitica([]byte(doc)); err == nil {
				t.Fatal("se esperaba error")
			}
		})
	}
	if _, err := auth.ParsePolitica(nil); err != nil {
		t.Fatalf("política vacía: %v", err)
	}
	fsys := fstest.MapFS{"politica.yaml": {Data: []byte(politicaYAML)}, "mala.yaml": {Data: []byte("x: 1")}}
	if _, err := auth.CargarPolitica(fsys, "politica.yaml"); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.CargarPolitica(fsys, "no-existe.yaml"); err == nil {
		t.Fatal("archivo inexistente")
	}
	if auth.MustPolitica(fsys, "politica.yaml") == nil {
		t.Fatal("MustPolitica nil")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("MustPolitica debía entrar en pánico")
		}
	}()
	auth.MustPolitica(fsys, "mala.yaml")
}
