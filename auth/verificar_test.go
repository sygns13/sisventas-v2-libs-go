package auth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
	"github.com/sygns13/sisventas-v2-libs-go/auth/testkit"
	"github.com/sygns13/sisventas-v2-libs-go/config"
)

const politicaYAML = `
roles:
  empresa-owner: [catalogo:leer, catalogo:editar, ventas:anular]
  empresa-admin: [catalogo:leer, catalogo:editar, ventas:anular]
  vendedor: [catalogo:leer, ventas:emitir]
servicios:
  svc-ventas: [catalogo:leer]
`

func politica(t *testing.T) *auth.Politica {
	t.Helper()
	p, err := auth.ParsePolitica([]byte(politicaYAML))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func nuevoVerificador(t *testing.T, idp *testkit.IdP, ajustes ...func(*auth.Config)) auth.Verifier {
	t.Helper()
	cfg := idp.Config()
	cfg.Politica = politica(t)
	cfg.Logger = silencio
	for _, a := range ajustes {
		a(&cfg)
	}
	v, err := auth.NewVerifier(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestConfig_DesdeEntorno(t *testing.T) {
	env := map[string]string{"SV_IDP_ISSUER": "https://auth.sisventas.localhost/realms/sisventas"}
	cfg, err := config.LoadFrom[auth.Config]("SV_IDP", func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Audience != "sisventas-api" || cfg.Leeway != 30*time.Second || !slices.Equal(cfg.Algs, []string{"RS256", "ES256"}) ||
		cfg.Refresco != 15*time.Minute || cfg.RefrescoMin != 30*time.Second || cfg.JWKSURL != "" {
		t.Fatalf("defaults: %+v", cfg)
	}
	if _, err := config.LoadFrom[auth.Config]("SV_IDP", func(string) (string, bool) { return "", false }); err == nil {
		t.Fatal("sin SV_IDP_ISSUER debía fallar")
	}
}

func TestNewVerifier_ConfigInvalida(t *testing.T) {
	casos := map[string]auth.Config{
		"hs256":      {Issuer: "x", Audience: "a", Algs: []string{"HS256"}},
		"none":       {Issuer: "x", Audience: "a", Algs: []string{"none"}},
		"sin_issuer": {Audience: "a", Algs: []string{"RS256"}},
		"sin_aud":    {Issuer: "x", Algs: []string{"RS256"}},
		"sin_algs":   {Issuer: "x", Audience: "a"},
		"leeway_neg": {Issuer: "x", Audience: "a", Algs: []string{"RS256"}, Leeway: -time.Second},
	}
	for nombre, cfg := range casos {
		t.Run(nombre, func(t *testing.T) {
			if _, err := auth.NewVerifier(t.Context(), cfg); err == nil {
				t.Fatal("se esperaba error")
			}
		})
	}
}

func TestVerify_Usuario(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp)
	c := idp.Usuario(testkit.TenantA, "vendedor", "empresa-admin").Con("roles", []string{"extra-realm"})
	p, err := v.Verify(t.Context(), idp.Firmar(c))
	if err != nil {
		t.Fatal(err)
	}
	if p.TenantID != testkit.TenantA || p.Servicio || p.Cliente != testkit.ClienteSPA || p.Email != "usuario@empresa.test" ||
		p.Sub != c["sub"] {
		t.Fatalf("principal: %+v", p)
	}
	if !slices.Equal(p.Roles, []string{"empresa-admin", "extra-realm", "vendedor"}) {
		t.Fatalf("roles: %v", p.Roles)
	}
	if !slices.Equal(p.Permisos, []string{"catalogo:editar", "catalogo:leer", "ventas:anular", "ventas:emitir"}) {
		t.Fatalf("permisos: %v", p.Permisos)
	}
	if !p.Tiene("vendedor") || p.Tiene("cajero") || !p.Puede("catalogo:leer", "ventas:anular") || p.Puede("caja:operar") {
		t.Fatal("Tiene/Puede")
	}
	if d := time.Until(p.Expira); d < 9*time.Minute || d > 11*time.Minute {
		t.Fatalf("Expira: %v", p.Expira)
	}
}

func TestVerify_RolesSoloDeLaEmpresaActiva(t *testing.T) {
	// R54: los roles de empresa salen solo de tenant[tenant_id], de Audience.
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp)
	tenant := map[string]any{testkit.TenantB.String(): map[string]any{
		"resource_access": map[string]any{
			"sisventas-api": map[string]any{"roles": []string{"cajero"}},
			"otro-cliente":  map[string]any{"roles": []string{"empresa-owner"}},
		},
		"roles": []string{"empresa-admin"},
	}}
	// resource_access en la raíz (donde Keycloak pone los roles de cliente si
	// un mapper los agrega) no cuenta: no está atado a ninguna empresa.
	c := idp.Usuario(testkit.TenantA).Con("tenant", tenant).
		Con("resource_access", map[string]any{"sisventas-api": map[string]any{"roles": []string{"empresa-owner"}}})
	p, err := v.Verify(t.Context(), idp.Firmar(c))
	if err != nil {
		t.Fatal(err)
	}
	if p.TenantID != testkit.TenantB || !slices.Equal(p.Roles, []string{"cajero"}) || len(p.Permisos) != 0 {
		t.Fatalf("principal: %+v", p)
	}
}

func TestVerify_Plataforma(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp)
	p, err := v.Verify(t.Context(), idp.Firmar(idp.Plataforma()))
	if err != nil {
		t.Fatal(err)
	}
	if p.TenantID != uuid.Nil || !p.Tiene(auth.RolPlataforma) || p.Servicio {
		t.Fatalf("principal: %+v", p)
	}
}

func TestVerify_Servicio(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp)
	// Un claim roles en un token de servicio se ignora: permisos solo por azp.
	p, err := v.Verify(t.Context(), idp.Firmar(idp.Servicio("svc-ventas").Con("roles", []string{"empresa-owner"})))
	if err != nil {
		t.Fatal(err)
	}
	if !p.Servicio || p.Cliente != "svc-ventas" || p.TenantID != uuid.Nil || len(p.Roles) != 0 ||
		!slices.Equal(p.Permisos, []string{"catalogo:leer"}) {
		t.Fatalf("principal: %+v", p)
	}
	p, err = v.Verify(t.Context(), idp.Firmar(idp.Servicio("svc-otro")))
	if err != nil || len(p.Permisos) != 0 {
		t.Fatalf("svc sin política: %+v %v", p, err)
	}
}

func TestVerify_SinPolitica(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp, func(c *auth.Config) { c.Politica = nil })
	p, err := v.Verify(t.Context(), idp.Firmar(idp.Usuario(testkit.TenantA, "empresa-owner")))
	if err != nil || len(p.Permisos) != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	p, err = v.Verify(t.Context(), idp.Firmar(idp.Servicio("svc-ventas")))
	if err != nil || len(p.Permisos) != 0 {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestVerify_Rechazos(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp)
	ok := idp.Usuario(testkit.TenantA, "vendedor")
	ahora := time.Now()

	sinKID, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: mustRSA(t)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	firmarSinKID := func() string {
		obj, err := sinKID.Sign([]byte(`{"sub":"x"}`))
		if err != nil {
			t.Fatal(err)
		}
		s, _ := obj.CompactSerialize()
		return s
	}
	cab := base64.RawURLEncoding.EncodeToString

	casos := []struct {
		nombre string
		token  string
		err    error
	}{
		{"vacio", "", auth.ErrSinToken},
		{"grande", strings.Repeat("a", 17<<10), auth.ErrMalFormado},
		{"dos_partes", "a.b", auth.ErrMalFormado},
		{"cabecera_no_b64", "%%%.b.c", auth.ErrMalFormado},
		{"cabecera_no_json", cab([]byte("x")) + ".b.c", auth.ErrMalFormado},
		{"payload_no_b64", cab([]byte(`{"alg":"RS256","kid":"k"}`)) + ".%%%.c", auth.ErrMalFormado},
		{"alg_none", testkit.SinFirma(t, ok), auth.ErrAlgoritmo},
		{"hs256", testkit.FirmarHS256(t, []byte("clave-legado-0123456789abcdef0123"), "", ok), auth.ErrAlgoritmo},
		{"confusion", idp.ConfusionDeClave(ok), auth.ErrAlgoritmo},
		{"sin_kid", firmarSinKID(), auth.ErrFirma},
		{"alterado", testkit.Alterar(t, idp.Firmar(ok), ok.Con("sub", "otro")), auth.ErrFirma},
		{"kid_desconocido", idp.FirmarNoPublicada(ok), auth.ErrKIDDesconocido},
		{"vencido", idp.Firmar(ok.Vence(ahora.Add(-31 * time.Second))), auth.ErrVencido},
		{"nbf_futuro", idp.Firmar(ok.Con("nbf", ahora.Add(time.Minute).Unix())), auth.ErrNoVigente},
		{"iat_futuro", idp.Firmar(ok.Con("iat", ahora.Add(time.Minute).Unix())), auth.ErrNoVigente},
		{"iss", idp.Firmar(ok.Con("iss", "https://otro/realms/sisventas")), auth.ErrIssuer},
		{"aud", idp.Firmar(ok.Con("aud", "account")), auth.ErrAudiencia},
		{"aud_ausente", idp.Firmar(ok.Sin("aud")), auth.ErrAudiencia},
		{"sin_exp", idp.Firmar(ok.Sin("exp")), auth.ErrMalFormado},
		{"sin_sub", idp.Firmar(ok.Sin("sub")), auth.ErrMalFormado},
		{"typ_id_token", idp.Firmar(ok.Con("typ", "ID")), auth.ErrMalFormado},
		{"aud_numero", idp.Firmar(ok.Con("aud", 5)), auth.ErrMalFormado},
		{"roles_no_lista", idp.Firmar(ok.Con("roles", "x")), auth.ErrMalFormado},
		{"tenant_vacio", idp.Firmar(ok.Con("tenant", map[string]any{})), auth.ErrTenant},
		{"tenant_null", idp.Firmar(ok.Con("tenant", nil)), auth.ErrTenant},
		{"tenant_ausente", idp.Firmar(ok.Sin("tenant")), auth.ErrTenant},
		{"tenant_dos", idp.Firmar(ok.Con("tenant", testkit.Tenant(map[uuid.UUID][]string{testkit.TenantA: nil, testkit.TenantB: nil}))), auth.ErrTenant},
		{"tenant_no_uuid", idp.Firmar(ok.Con("tenant", map[string]any{"abc": map[string]any{}})), auth.ErrTenant},
		{"tenant_uuid_mayusculas", idp.Firmar(ok.Con("tenant", map[string]any{strings.ToUpper(testkit.TenantA.String()): map[string]any{}})), auth.ErrTenant},
		{"tenant_uuid_nil", idp.Firmar(ok.Con("tenant", map[string]any{uuid.Nil.String(): map[string]any{}})), auth.ErrTenant},
		{"tenant_valor_no_objeto", idp.Firmar(ok.Con("tenant", map[string]any{testkit.TenantA.String(): "x"})), auth.ErrTenant},
		{"tenant_lista", idp.Firmar(ok.Con("tenant", []string{testkit.TenantA.String()})), auth.ErrTenant},
		{"servicio_con_tenant", idp.Firmar(idp.Servicio("svc-ventas").Con("tenant", testkit.Tenant(map[uuid.UUID][]string{testkit.TenantA: nil}))), auth.ErrTenant},
		// R131: platform-admin con empresa → 401 (H-IDN-01: su token no la lleva).
		{"platform_admin_con_empresa", idp.Firmar(idp.Plataforma().Con("tenant", testkit.Tenant(map[uuid.UUID][]string{testkit.TenantA: {"empresa-owner"}}))), auth.ErrTenant},
		{"platform_admin_dos_empresas", idp.Firmar(idp.Plataforma().Con("tenant", testkit.Tenant(map[uuid.UUID][]string{testkit.TenantA: nil, testkit.TenantB: nil}))), auth.ErrTenant},
		// R133: servicio = azp svc-* y client_id = azp (solo client_credentials).
		{"servicio_sin_client_id", idp.Firmar(idp.Servicio("svc-ventas").Sin("client_id")), auth.ErrServicio},
		{"servicio_client_id_distinto", idp.Firmar(idp.Servicio("svc-ventas").Con("client_id", "svc-otro")), auth.ErrServicio},
		{"usuario_de_cliente_svc_sin_empresa", idp.Firmar(ok.Sin("tenant").Con("azp", "svc-ventas")), auth.ErrServicio},
		{"client_id_fuera_de_svc", idp.Firmar(idp.Plataforma().Con("client_id", "admin-cli").Con("azp", "admin-cli")), auth.ErrServicio},
		{"client_id_en_token_de_usuario", idp.Firmar(ok.Con("client_id", testkit.ClienteSPA)), auth.ErrServicio},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			_, err := v.Verify(t.Context(), c.token)
			if !errors.Is(err, c.err) {
				t.Fatalf("error %v, se esperaba %v", err, c.err)
			}
		})
	}
}

func TestVerify_VencidoDentroDeTolerancia(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp)
	tok := idp.Firmar(idp.Usuario(testkit.TenantA).Vence(time.Now().Add(-20 * time.Second)))
	if _, err := v.Verify(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
}

func TestMotivo(t *testing.T) {
	errs := map[error]string{
		nil:                    "ok",
		errors.New("x"):        "otro",
		auth.ErrSinToken:       "sin_token",
		auth.ErrMalFormado:     "mal_formado",
		auth.ErrAlgoritmo:      "algoritmo",
		auth.ErrKIDDesconocido: "kid_desconocido",
		auth.ErrFirma:          "firma",
		auth.ErrVencido:        "vencido",
		auth.ErrNoVigente:      "no_vigente",
		auth.ErrIssuer:         "issuer",
		auth.ErrAudiencia:      "audiencia",
		auth.ErrTenant:         "tenant",
		auth.ErrServicio:       "servicio",
		auth.ErrJWKS:           "jwks",
		auth.ErrSinPrincipal:   "sin_principal",
		auth.ErrSinEmpresa:     "sin_empresa",
		auth.ErrPermiso:        "permiso",
		auth.ErrNoServicio:     "no_servicio",
	}
	for err, want := range errs {
		if got := auth.Motivo(err); got != want {
			t.Errorf("Motivo(%v) = %q, want %q", err, got, want)
		}
	}
}

// --- JWKS ---

func TestJWKS_KIDRotado_LimiteDeFrecuencia(t *testing.T) {
	// design §4: kid desconocido → refresca como máximo 1 vez cada RefrescoMin.
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp, func(c *auth.Config) { c.RefrescoMin = 30 * time.Second })
	ahora := time.Now()
	auth.FijarRelojJWKS(v, func() time.Time { return ahora })
	base := idp.PeticionesJWKS()

	idp.Rotar(jose.ES256)
	tok := idp.Firmar(idp.Usuario(testkit.TenantA))
	if _, err := v.Verify(t.Context(), tok); !errors.Is(err, auth.ErrKIDDesconocido) {
		t.Fatalf("antes de RefrescoMin: %v", err)
	}
	if n := idp.PeticionesJWKS(); n != base {
		t.Fatalf("descargó el JWKS antes de RefrescoMin (%d → %d)", base, n)
	}
	ahora = ahora.Add(31 * time.Second)
	if _, err := v.Verify(t.Context(), tok); err != nil {
		t.Fatalf("después de RefrescoMin: %v", err)
	}
	if n := idp.PeticionesJWKS(); n != base+1 {
		t.Fatalf("peticiones JWKS %d, se esperaba %d", n, base+1)
	}
	// Un kid que sigue sin existir no vuelve a descargar dentro de la ventana.
	for range 5 {
		_, _ = v.Verify(t.Context(), idp.FirmarNoPublicada(idp.Usuario(testkit.TenantA)))
	}
	if n := idp.PeticionesJWKS(); n != base+1 {
		t.Fatalf("kid inexistente repetido descargó el JWKS (%d)", n)
	}
}

func TestJWKS_KIDDesconocidoConcurrente_UnaDescarga(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp, func(c *auth.Config) { c.RefrescoMin = time.Hour })
	ahora := time.Now().Add(2 * time.Hour) // pasó RefrescoMin desde la carga
	auth.FijarRelojJWKS(v, func() time.Time { return ahora })
	base := idp.PeticionesJWKS()
	idp.Rotar(jose.RS256)
	tok := idp.Firmar(idp.Usuario(testkit.TenantA))
	var wg sync.WaitGroup
	var fallos atomic.Int32
	for range 20 {
		wg.Go(func() {
			if _, err := v.Verify(context.Background(), tok); err != nil {
				fallos.Add(1)
			}
		})
	}
	wg.Wait()
	// Con el reloj fijo, solo la primera descarga pasa el límite: las
	// concurrentes la comparten (singleflight) y las tardías ven la clave.
	if n := idp.PeticionesJWKS(); n != base+1 {
		t.Fatalf("peticiones JWKS %d, se esperaba %d", n, base+1)
	}
	if fallos.Load() != 0 {
		t.Fatalf("%d verificaciones fallaron", fallos.Load())
	}
}

func TestJWKS_ClaveRetirada(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	viejo := idp.KIDActivo()
	tokViejo := idp.Firmar(idp.Usuario(testkit.TenantA))
	idp.Rotar(jose.RS256)
	idp.Retirar(viejo)
	v := nuevoVerificador(t, idp)
	if _, err := v.Verify(t.Context(), tokViejo); !errors.Is(err, auth.ErrKIDDesconocido) {
		t.Fatalf("clave retirada: %v", err)
	}
	if _, err := v.Verify(t.Context(), idp.Firmar(idp.Usuario(testkit.TenantA))); err != nil {
		t.Fatal(err)
	}
}

func TestJWKS_RefrescoPeriodico(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp, func(c *auth.Config) { c.Refresco = 20 * time.Millisecond; c.RefrescoMin = time.Hour })
	ahora := time.Now()
	auth.FijarRelojJWKS(v, func() time.Time { return ahora }) // el kid desconocido no puede refrescar
	idp.Rotar(jose.ES256)
	tok := idp.Firmar(idp.Usuario(testkit.TenantA))
	esperar(t, func() bool { _, err := v.Verify(t.Context(), tok); return err == nil })
}

func TestJWKS_IdPCaido_SigueConLaCache(t *testing.T) {
	// IDN-NF5: si el IdP cae, los tokens vigentes siguen validándose.
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp, func(c *auth.Config) { c.Refresco = 10 * time.Millisecond })
	idp.Caer(true)
	base := idp.PeticionesJWKS()
	esperar(t, func() bool { return idp.PeticionesJWKS() >= base+2 }) // refrescos fallidos
	if _, err := v.Verify(t.Context(), idp.Firmar(idp.Usuario(testkit.TenantA))); err != nil {
		t.Fatal(err)
	}
	if err := auth.Check(v).Fn(t.Context()); err != nil {
		t.Fatalf("Check con caché: %v", err)
	}
}

func TestJWKS_ArranqueSinIdP_ReintentaEnSegundoPlano(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	idp.Caer(true)
	v := nuevoVerificador(t, idp, func(c *auth.Config) { c.RefrescoMin = 10 * time.Millisecond })
	tok := idp.Firmar(idp.Usuario(testkit.TenantA))
	if _, err := v.Verify(t.Context(), tok); !errors.Is(err, auth.ErrJWKS) {
		t.Fatalf("sin JWKS: %v", err)
	}
	chk := auth.Check(v)
	if chk.Name != "jwks" || !errors.Is(chk.Fn(t.Context()), auth.ErrJWKS) {
		t.Fatal("Check debía fallar sin JWKS")
	}
	idp.Caer(false)
	esperar(t, func() bool { return chk.Fn(t.Context()) == nil })
	if _, err := v.Verify(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
}

func TestJWKS_URLInterna(t *testing.T) {
	// SV_IDP_JWKS_URL: el JWKS se baja de la URL dada sin discovery; iss se
	// sigue validando contra Issuer.
	idp := testkit.NuevoIdP(t)
	var disc atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "well-known") {
			disc.Add(1)
		}
		res, err := http.Get(idp.JWKSURL())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = res.Body.Close() }()
		w.Header().Set("Content-Type", "application/json")
		b, _ := io.ReadAll(res.Body)
		_, _ = w.Write(b)
	}))
	t.Cleanup(proxy.Close)
	v := nuevoVerificador(t, idp, func(c *auth.Config) {
		c.Issuer = "https://auth.sisventas.localhost/realms/sisventas"
		c.JWKSURL = proxy.URL + "/certs"
		c.HTTPClient = nil
	})
	tok := idp.Firmar(idp.Usuario(testkit.TenantA).Con("iss", "https://auth.sisventas.localhost/realms/sisventas"))
	if _, err := v.Verify(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	if disc.Load() != 0 {
		t.Fatal("con JWKSURL no debe pedir la discovery")
	}
}

func TestJWKS_ErroresDeDescarga(t *testing.T) {
	casos := map[string]http.HandlerFunc{
		"discovery_500": func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "x", 500) },
		"discovery_no_json": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("<html>"))
		},
		"discovery_otro_issuer": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"issuer":"https://otro","jwks_uri":"http://x"}`))
		},
		"discovery_sin_jwks_uri": nil, // se arma abajo con el issuer correcto
		"jwks_solo_enc":          nil,
	}
	for nombre, h := range casos {
		t.Run(nombre, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case h != nil:
					h(w, r)
				case nombre == "discovery_sin_jwks_uri":
					_, _ = w.Write([]byte(`{"issuer":"` + srv.URL + `"}`))
				case strings.Contains(r.URL.Path, "well-known"):
					_, _ = w.Write([]byte(`{"issuer":"` + srv.URL + `","jwks_uri":"` + srv.URL + `/certs"}`))
				default:
					k := jose.JSONWebKey{Key: mustRSA(t).Public(), KeyID: "e", Use: "enc"}
					b, _ := k.MarshalJSON()
					_, _ = w.Write([]byte(`{"keys":[` + string(b) + `,{"kty":"oct","kid":"s","k":"c2VjcmV0bw"}]}`))
				}
			}))
			t.Cleanup(srv.Close)
			v, err := auth.NewVerifier(t.Context(), auth.Config{Issuer: srv.URL, Audience: "a", Algs: []string{"RS256"}, Logger: silencio})
			if err != nil {
				t.Fatal(err)
			}
			if err := auth.Check(v).Fn(t.Context()); !errors.Is(err, auth.ErrJWKS) {
				t.Fatalf("Check: %v", err)
			}
		})
	}
}

func TestJWKS_ContextoCancelado(t *testing.T) {
	// El llamador deja de esperar cuando su ctx termina.
	bloqueo := make(chan struct{})
	var srv *httptest.Server
	primera := true
	var mu sync.Mutex
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "well-known") {
			_, _ = w.Write([]byte(`{"issuer":"` + srv.URL + `","jwks_uri":"` + srv.URL + `/certs"}`))
			return
		}
		mu.Lock()
		p := primera
		primera = false
		mu.Unlock()
		if !p {
			<-bloqueo
		}
		http.Error(w, "x", 500)
	}))
	t.Cleanup(func() { close(bloqueo); srv.Close() })
	idp := testkit.NuevoIdP(t)
	v, err := auth.NewVerifier(t.Context(), auth.Config{Issuer: srv.URL, Audience: testkit.Audience, Algs: []string{"RS256"},
		RefrescoMin: time.Nanosecond, Refresco: time.Hour, Logger: silencio})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	tok := idp.Firmar(idp.Usuario(testkit.TenantA).Con("iss", srv.URL))
	inicio := time.Now()
	if _, err := v.Verify(ctx, tok); !errors.Is(err, auth.ErrJWKS) {
		t.Fatalf("err %v", err)
	}
	if time.Since(inicio) > 5*time.Second {
		t.Fatal("no respetó la cancelación")
	}
}

// --- utilidades ---

var silencio = slog.New(slog.DiscardHandler)

func timeHace(t *testing.T, segundos int) time.Time {
	t.Helper()
	return time.Now().Add(-time.Duration(segundos) * time.Second)
}

func mustRSA(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func esperar(t *testing.T, cond func() bool) {
	t.Helper()
	limite := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(limite) {
			t.Fatal("tiempo agotado esperando la condición")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
