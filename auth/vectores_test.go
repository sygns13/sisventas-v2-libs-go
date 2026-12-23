package auth_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
	"github.com/sygns13/sisventas-v2-libs-go/auth/testkit"
)

// Vectores de verificación de tokens compartidos entre lenguajes
// (06-precios-promociones T3): contratos/fixtures/auth/verificacion.v1.json
// los fija y cada implementación (libs-go/auth, sv-plataforma de Rust) debe
// dar el mismo resultado, motivo y principal con el mismo token, JWKS y hora.
// La copia de testdata lleva su manifiesto SHA-256.
//
// Regenerarlos (claves nuevas, que se descartan: no hay llave privada en git):
//
//	SV_GENERAR_VECTORES=1 go test -count=1 -run TestVectores ./auth
//
// Escribe la copia de testdata y, si está al lado, el repo contratos.
const (
	dirVectores     = "testdata/vectores"
	archivoVectores = "verificacion.v1.json"
	origenVectores  = "../../contratos/fixtures/auth"
)

type vectores struct {
	Descripcion string          `json:"descripcion"`
	Issuer      string          `json:"issuer"`
	Audience    string          `json:"audience"`
	ToleranciaS int             `json:"toleranciaSegundos"`
	Algoritmos  []string        `json:"algoritmos"`
	Ahora       time.Time       `json:"ahora"`
	Politica    string          `json:"politica"`
	JWKS        json.RawMessage `json:"jwks"`
	Casos       []vector        `json:"casos"`
}

type vector struct {
	Nombre string `json:"nombre"`
	Token  string `json:"token"`
	// Motivo de auth.Motivo: "ok" = aceptado.
	Motivo    string             `json:"motivo"`
	Principal *vectorDePrincipal `json:"principal,omitempty"`
}

type vectorDePrincipal struct {
	Sub      string   `json:"sub"`
	TenantID string   `json:"tenantId"` // vacío sin empresa
	Roles    []string `json:"roles"`
	Email    string   `json:"email"`
	Servicio bool     `json:"servicio"`
	Cliente  string   `json:"cliente"`
	Permisos []string `json:"permisos"`
	Expira   int64    `json:"expira"`
}

func TestVectores(t *testing.T) {
	if os.Getenv("SV_GENERAR_VECTORES") != "" {
		generarVectores(t)
	}
	b := leerVectores(t)
	var vs vectores
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs.Casos) < 40 {
		t.Fatalf("solo %d casos", len(vs.Casos))
	}
	v := verificadorDeVectores(t, vs)
	for _, c := range vs.Casos {
		t.Run(c.Nombre, func(t *testing.T) {
			p, err := v.Verify(t.Context(), c.Token)
			if got := auth.Motivo(err); got != c.Motivo {
				t.Fatalf("motivo %q (%v), se esperaba %q", got, err, c.Motivo)
			}
			if err != nil {
				return
			}
			got, _ := json.Marshal(comoVector(p))
			want, _ := json.Marshal(c.Principal)
			if string(got) != string(want) {
				t.Errorf("principal\n %s\nse esperaba\n %s", got, want)
			}
		})
	}
}

// leerVectores lee la copia, la compara con su manifiesto y, si está el repo
// contratos, con él.
func leerVectores(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dirVectores, archivoVectores))
	if err != nil {
		t.Fatal(err)
	}
	b = sinCR(b)
	man, err := os.ReadFile(filepath.Join(dirVectores, "MANIFIESTO.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	if string(sinCR(man)) != manifiestoVectores(b) {
		t.Fatal("la copia de los vectores no coincide con su manifiesto")
	}
	if o, err := os.ReadFile(filepath.Join(origenVectores, archivoVectores)); err == nil && string(sinCR(o)) != string(b) {
		t.Fatal("la copia de los vectores difiere de ../contratos/fixtures/auth")
	}
	return b
}

func sinCR(b []byte) []byte { return []byte(strings.ReplaceAll(string(b), "\r", "")) }

func manifiestoVectores(b []byte) string {
	s := sha256.Sum256(b)
	return fmt.Sprintf("%s  %s\n", hex.EncodeToString(s[:]), archivoVectores)
}

func verificadorDeVectores(t *testing.T, vs vectores) auth.Verifier {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(vs.JWKS)
	}))
	t.Cleanup(srv.Close)
	pol, err := auth.ParsePolitica([]byte(vs.Politica))
	if err != nil {
		t.Fatal(err)
	}
	v, err := auth.NewVerifier(t.Context(), auth.Config{
		Issuer: vs.Issuer, Audience: vs.Audience, Algs: vs.Algoritmos,
		Leeway:  time.Duration(vs.ToleranciaS) * time.Second,
		JWKSURL: srv.URL, Refresco: time.Hour, RefrescoMin: time.Hour,
		Politica: pol, Logger: silencio,
	})
	if err != nil {
		t.Fatal(err)
	}
	auth.FijarReloj(v, func() time.Time { return vs.Ahora })
	return v
}

func comoVector(p auth.Principal) *vectorDePrincipal {
	v := &vectorDePrincipal{
		Sub: p.Sub, Email: p.Email, Servicio: p.Servicio, Cliente: p.Cliente, Expira: p.Expira.Unix(),
		Roles: append([]string{}, p.Roles...), Permisos: append([]string{}, p.Permisos...),
	}
	if p.TenantID != uuid.Nil {
		v.TenantID = p.TenantID.String()
	}
	return v
}

func generarVectores(t *testing.T) {
	t.Helper()
	const issuer = "https://auth.sisventas.test/realms/sisventas"
	ahora := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)

	idp := testkit.NuevoIdP(t)
	rs := func(c testkit.Claims) string { return idp.Firmar(c) }
	// Reloj e issuer fijos; sub y sid estables.
	fijar := func(c testkit.Claims) testkit.Claims {
		return c.Con("iss", issuer).Con("iat", ahora.Unix()).Vence(ahora.Add(10*time.Minute)).
			Con("sub", "0193a1c0-0000-7000-8000-000000000001").Sin("sid")
	}
	usuario := fijar(idp.Usuario(testkit.TenantA, "vendedor"))
	plataforma := fijar(idp.Plataforma())
	servicio := fijar(idp.Servicio("svc-ventas"))
	tenant := func(m map[uuid.UUID][]string) map[string]any { return testkit.Tenant(m) }

	type nuevo struct{ nombre, token, motivo string }
	var casos []nuevo
	add := func(nombre, motivo, token string) { casos = append(casos, nuevo{nombre, token, motivo}) }

	add("usuario", "ok", rs(usuario))
	add("usuario_varios_roles", "ok", rs(usuario.Con("tenant", tenant(map[uuid.UUID][]string{testkit.TenantB: {"vendedor", "empresa-admin", "vendedor"}}))))
	add("usuario_rol_desconocido", "ok", rs(usuario.Con("tenant", tenant(map[uuid.UUID][]string{testkit.TenantA: {"otro"}}))))
	add("usuario_sin_roles", "ok", rs(usuario.Con("tenant", map[string]any{testkit.TenantA.String(): map[string]any{}})))
	add("usuario_roles_fuera_de_tenant", "ok", rs(usuario.Con("resource_access", map[string]any{testkit.Audience: map[string]any{"roles": []string{"empresa-owner"}}})))
	add("usuario_aud_texto", "ok", rs(usuario.Con("aud", testkit.Audience)))
	add("usuario_sin_typ", "ok", rs(usuario.Sin("typ")))
	add("plataforma", "ok", rs(plataforma))
	add("servicio", "ok", rs(servicio))
	add("servicio_sin_politica", "ok", rs(servicio.Con("azp", "svc-otro").Con("client_id", "svc-otro")))
	add("vencido_en_el_limite", "ok", rs(usuario.Vence(ahora.Add(-30*time.Second))))
	add("nbf_en_el_limite", "ok", rs(usuario.Con("nbf", ahora.Add(30*time.Second).Unix())))

	add("vacio", "sin_token", "")
	add("grande", "mal_formado", strings.Repeat("a", 17<<10))
	add("basura", "mal_formado", "no-es-un-jwt")
	cab := base64.RawURLEncoding.EncodeToString
	add("cabecera_no_b64", "mal_formado", "%%%.b.c")
	add("cabecera_no_json", "mal_formado", cab([]byte("x"))+".b.c")
	add("payload_no_b64", "mal_formado", cab([]byte(`{"alg":"RS256","kid":"k"}`))+".%%%.c")
	add("alg_none", "algoritmo", testkit.SinFirma(t, usuario))
	add("hs256", "algoritmo", testkit.FirmarHS256(t, []byte(strings.Repeat("vector-", 6)), "", usuario))
	add("confusion_de_clave", "algoritmo", idp.ConfusionDeClave(usuario))
	add("alterado", "firma", testkit.Alterar(t, rs(usuario), usuario.Con("sub", "otro")))
	sinKID, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: mustRSA(t)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := sinKID.Sign([]byte(`{"sub":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	add("sin_kid", "firma", tok)
	add("kid_desconocido", "kid_desconocido", idp.FirmarNoPublicada(usuario))
	add("vencido", "vencido", rs(usuario.Vence(ahora.Add(-31*time.Second))))
	add("nbf_futuro", "no_vigente", rs(usuario.Con("nbf", ahora.Add(31*time.Second).Unix())))
	add("iat_futuro", "no_vigente", rs(usuario.Con("iat", ahora.Add(31*time.Second).Unix())))
	add("iss_incorrecto", "issuer", rs(usuario.Con("iss", "https://otro.test/realms/sisventas")))
	add("aud_incorrecto", "audiencia", rs(usuario.Con("aud", []string{"otra-api", "account"})))
	add("aud_ausente", "audiencia", rs(usuario.Sin("aud")))
	add("aud_numero", "mal_formado", rs(usuario.Con("aud", 5)))
	add("iss_y_vencido", "issuer", rs(usuario.Con("iss", "https://otro.test").Vence(ahora.Add(-time.Hour))))
	add("sin_exp", "mal_formado", rs(usuario.Sin("exp")))
	add("sin_sub", "mal_formado", rs(usuario.Sin("sub")))
	add("typ_id_token", "mal_formado", rs(usuario.Con("typ", "ID")))
	add("roles_no_lista", "mal_formado", rs(usuario.Con("roles", "x")))
	add("tenant_ausente", "tenant", rs(usuario.Sin("tenant")))
	add("tenant_null", "tenant", rs(usuario.Con("tenant", nil)))
	add("tenant_vacio", "tenant", rs(usuario.Con("tenant", map[string]any{})))
	add("tenant_dos_empresas", "tenant", rs(usuario.Con("tenant", tenant(map[uuid.UUID][]string{testkit.TenantA: nil, testkit.TenantB: nil}))))
	add("tenant_no_uuid", "tenant", rs(usuario.Con("tenant", map[string]any{"empresa-1": map[string]any{}})))
	add("tenant_uuid_mayusculas", "tenant", rs(usuario.Con("tenant", map[string]any{strings.ToUpper(testkit.TenantA.String()): map[string]any{}})))
	add("tenant_uuid_nil", "tenant", rs(usuario.Con("tenant", map[string]any{uuid.Nil.String(): map[string]any{}})))
	add("tenant_valor_no_objeto", "tenant", rs(usuario.Con("tenant", map[string]any{testkit.TenantA.String(): "x"})))
	add("tenant_lista", "tenant", rs(usuario.Con("tenant", []string{testkit.TenantA.String()})))
	add("plataforma_con_empresa", "tenant", rs(plataforma.Con("tenant", tenant(map[uuid.UUID][]string{testkit.TenantA: {"empresa-owner"}}))))
	add("servicio_con_tenant", "tenant", rs(servicio.Con("tenant", tenant(map[uuid.UUID][]string{testkit.TenantA: nil}))))
	add("servicio_sin_client_id", "servicio", rs(servicio.Sin("client_id")))
	add("servicio_client_id_distinto", "servicio", rs(servicio.Con("client_id", "svc-otro")))
	add("usuario_de_cliente_svc", "servicio", rs(usuario.Sin("tenant").Con("azp", "svc-ventas")))
	add("client_id_fuera_de_svc", "servicio", rs(plataforma.Con("client_id", "admin-cli").Con("azp", "admin-cli")))
	add("client_id_en_token_de_usuario", "servicio", rs(usuario.Con("client_id", testkit.ClienteSPA)))
	idp.Rotar(jose.ES256)
	add("usuario_es256", "ok", rs(usuario))
	add("alterado_es256", "firma", testkit.Alterar(t, rs(usuario), usuario.Con("sub", "otro")))

	res, err := http.Get(idp.JWKSURL())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	jwks, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	vs := vectores{
		Descripcion: "Verificación de access tokens (ADR-019; 02-identidad design §2.1 y §5): mismo token, JWKS y hora → mismo motivo y principal en todos los lenguajes. Generado por libs-go (auth/vectores_test.go) con claves descartadas; los tokens no sirven en ningún entorno.",
		Issuer:      issuer, Audience: testkit.Audience, ToleranciaS: 30, Algoritmos: []string{"RS256", "ES256"},
		Ahora: ahora, Politica: strings.TrimLeft(politicaYAML, "\n"), JWKS: jwks,
	}
	v := verificadorDeVectores(t, vs)
	for _, c := range casos {
		x := vector{Nombre: c.nombre, Token: c.token, Motivo: c.motivo}
		// El motivo lo fija la tabla; del verificador solo sale el principal,
		// que se revisa en el diff.
		p, err := v.Verify(t.Context(), c.token)
		if got := auth.Motivo(err); got != c.motivo {
			t.Fatalf("%s: motivo %q (%v), se esperaba %q", c.nombre, got, err, c.motivo)
		}
		if err == nil {
			x.Principal = comoVector(p)
		}
		if slices.ContainsFunc(vs.Casos, func(y vector) bool { return y.Nombre == x.Nombre }) {
			t.Fatalf("caso repetido: %s", x.Nombre)
		}
		vs.Casos = append(vs.Casos, x)
	}
	b, err := json.MarshalIndent(vs, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	escribir := func(ruta string, b []byte) {
		if err := os.MkdirAll(filepath.Dir(ruta), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ruta, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	escribir(filepath.Join(dirVectores, archivoVectores), b)
	escribir(filepath.Join(dirVectores, "MANIFIESTO.sha256"), []byte(manifiestoVectores(b)))
	if _, err := os.Stat("../../contratos/fixtures"); err == nil {
		escribir(filepath.Join(origenVectores, archivoVectores), b)
	}
}
