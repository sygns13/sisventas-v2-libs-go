package auth_test

// Integración con tokens REALES del Keycloak del compose (02-identidad T5,
// "integración con tokens reales de T4"). Se omite con -short o si falta
// SV_IDP_ISSUER (CI y el contenedor de -race no tienen el IdP). Requiere
// `task up` en identidad, la semilla de T4 (`task k6 -- semilla.js`) y:
//
//	SV_IDP_ISSUER=https://auth.sisventas.localhost/realms/sisventas
//	SV_IDP_ADMIN_USER, SV_IDP_ADMIN_PASSWORD, SV_IDP_CLIENT_FACTURACION_SECRET
//	(de plataforma/.env, solo en el entorno del proceso: ver CLAUDE.md).
//
// El login (PKCE S256 + paso Organization + TOTP) es el de
// identidad/pruebas/lib.js portado a Go. Las contraseñas se ponen al azar en
// cada corrida; no se imprime ningún token ni secreto.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
)

// Datos SINTÉTICOS de identidad/pruebas/semilla.js (solo local/CI).
var (
	kcTenantA = uuid.MustParse("01938f00-0000-7000-8000-00000000e00a")
	kcTenantB = uuid.MustParse("01938f00-0000-7000-8000-00000000e00b")
)

const (
	kcVendA      = "vend-a@a.test"     // vendedor en A
	kcAdminB     = "admin-b@b.test"    // empresa-admin en B
	kcMulti      = "multi@x.test"      // empresa-admin en A y vendedor en B
	kcPlataforma = "plataforma@x.test" // platform-admin (TOTP siempre)
)

type kc struct {
	t        *testing.T
	issuer   string
	base     string // https://auth.<dominio>
	redirect string
	admin    string // token de admin (master)
	http     *http.Client
}

func entornoKC(t *testing.T) (*kc, string) {
	t.Helper()
	if testing.Short() {
		t.Skip("integración con Keycloak: se omite con -short")
	}
	issuer := os.Getenv("SV_IDP_ISSUER")
	if issuer == "" {
		t.Skip("integración con Keycloak: falta SV_IDP_ISSUER (ver CLAUDE.md)")
	}
	var faltan []string
	for _, k := range []string{"SV_IDP_ADMIN_USER", "SV_IDP_ADMIN_PASSWORD", "SV_IDP_CLIENT_FACTURACION_SECRET"} {
		if os.Getenv(k) == "" {
			faltan = append(faltan, k)
		}
	}
	if len(faltan) > 0 {
		t.Fatalf("faltan variables: %v", faltan)
	}
	base, _, ok := strings.Cut(issuer, "/realms/")
	if !ok {
		t.Fatalf("SV_IDP_ISSUER sin /realms/: %s", issuer)
	}
	dominio := strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "auth.")
	k := &kc{t: t, issuer: issuer, base: base, redirect: "https://app." + dominio + "/", http: &http.Client{Timeout: 20 * time.Second}}
	k.admin = k.tokenAdmin()
	return k, os.Getenv("SV_IDP_CLIENT_FACTURACION_SECRET")
}

// pausa: sv-ratelimit-login (5/s por IP, ráfaga 10) en la URL pública.
func pausa() { time.Sleep(250 * time.Millisecond) }

func (k *kc) tokenAdmin() string {
	pausa()
	res, err := k.http.PostForm(k.base+"/realms/master/protocol/openid-connect/token", url.Values{
		"grant_type": {"password"}, "client_id": {"admin-cli"},
		"username": {os.Getenv("SV_IDP_ADMIN_USER")}, "password": {os.Getenv("SV_IDP_ADMIN_PASSWORD")},
	})
	if err != nil {
		k.t.Fatalf("token de admin: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&out) != nil {
		k.t.Fatalf("token de admin: estado %d", res.StatusCode)
	}
	return out.AccessToken
}

func (k *kc) adminDo(metodo, ruta string, cuerpo any, v any) int {
	k.t.Helper()
	var r io.Reader
	if cuerpo != nil {
		b, _ := json.Marshal(cuerpo)
		r = strings.NewReader(string(b))
	}
	pausa()
	req, _ := http.NewRequestWithContext(k.t.Context(), metodo, k.base+"/admin/realms/sisventas"+ruta, r)
	req.Header.Set("Authorization", "Bearer "+k.admin)
	req.Header.Set("Content-Type", "application/json")
	res, err := k.http.Do(req)
	if err != nil {
		k.t.Fatalf("admin %s %s: %v", metodo, ruta, err)
	}
	defer func() { _ = res.Body.Close() }()
	if v != nil {
		_ = json.NewDecoder(res.Body).Decode(v)
	}
	return res.StatusCode
}

// preparar deja al usuario de la semilla con contraseña nueva al azar, sin
// bloqueo por fuerza bruta y sin OTP configurado (prepararUsuario de lib.js).
func (k *kc) preparar(email string) string {
	k.t.Helper()
	var us []struct {
		ID string `json:"id"`
	}
	k.adminDo("GET", "/users?exact=true&username="+url.QueryEscape(email), nil, &us)
	if len(us) != 1 {
		k.t.Fatalf("falta %s: ¿corrió semilla.js (task k6 -- semilla.js en identidad)?", email)
	}
	id := us[0].ID
	pass := "Sv9!" + aleatorio(12)
	if c := k.adminDo("PUT", "/users/"+id+"/reset-password", map[string]any{"type": "password", "value": pass, "temporary": false}, nil); c != 204 {
		k.t.Fatalf("reset-password %s: %d", email, c)
	}
	k.adminDo("DELETE", "/attack-detection/brute-force/users/"+id, nil, nil)
	var creds []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}
	k.adminDo("GET", "/users/"+id+"/credentials", nil, &creds)
	for _, c := range creds {
		if c.Type == "otp" {
			k.adminDo("DELETE", "/users/"+id+"/credentials/"+c.ID, nil, nil)
		}
	}
	return pass
}

// --- navegador (authorization code + PKCE S256) ---

type sesion struct {
	k   *kc
	cli *http.Client
}

func (k *kc) nuevaSesion() *sesion {
	jar, _ := cookiejar.New(nil)
	return &sesion{k: k, cli: &http.Client{
		Jar: jar, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (s *sesion) pedir(metodo, u string, form url.Values) (int, string, string) {
	s.k.t.Helper()
	pausa()
	var r io.Reader
	if form != nil {
		r = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequestWithContext(s.k.t.Context(), metodo, u, r)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, err := s.cli.Do(req)
	if err != nil {
		s.k.t.Fatalf("%s %s: %v", metodo, u, err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, string(b), res.Header.Get("Location")
}

var (
	reAccion = regexp.MustCompile(`<form[^>]*action="([^"]+)"`)
	reTOTP   = regexp.MustCompile(`<input[^>]*name="totpSecret"[^>]*>`)
	reValor  = regexp.MustCompile(`value="([^"]*)"`)
)

func accion(body string) string {
	m := reAccion.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return html.UnescapeString(m[1])
}

func (s *sesion) urlAuth(scope, extra string) (string, string) {
	verifier := aleatorio(32)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {"sisventas-spa"}, "redirect_uri": {s.k.redirect}, "scope": {scope},
		"state": {aleatorio(12)}, "nonce": {aleatorio(12)}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
	}
	return s.k.issuer + "/protocol/openid-connect/auth?" + q.Encode() + extra, verifier
}

// login: formulario (identity-first si hay organizaciones), TOTP si lo pide
// (lo configura si hace falta) y canje del code. Devuelve el access token.
func (s *sesion) login(email, pass string) (string, error) {
	u, verifier := s.urlAuth("openid", "")
	est, body, _ := s.pedir("GET", u, nil)
	if est != 200 {
		return "", fmt.Errorf("auth: %d", est)
	}
	var loc string
	if !strings.Contains(body, `name="password"`) { // paso Organization: primero el email (R55)
		est, body, _ = s.pedir("POST", accion(body), url.Values{"username": {email}})
		if est != 200 || !strings.Contains(body, `name="password"`) {
			return "", fmt.Errorf("paso de email: %d", est)
		}
		est, body, loc = s.pedir("POST", accion(body), url.Values{"password": {pass}, "credentialId": {""}})
	} else {
		est, body, loc = s.pedir("POST", accion(body), url.Values{"username": {email}, "password": {pass}, "credentialId": {""}})
	}
	secreto := ""
	for range 6 {
		if est == 302 {
			if strings.HasPrefix(loc, s.k.redirect) {
				break
			}
			est, body, loc = s.pedir("GET", loc, nil)
			continue
		}
		switch {
		case est == 200 && reTOTP.MatchString(body):
			m := reValor.FindStringSubmatch(reTOTP.FindString(body))
			if m == nil {
				return "", errors.New("totpSecret sin valor")
			}
			secreto = html.UnescapeString(m[1])
			est, body, loc = s.pedir("POST", accion(body), url.Values{
				"totp": {totp(secreto)}, "totpSecret": {secreto}, "userLabel": {"prueba"}, "mode": {"manual"},
			})
		case est == 200 && strings.Contains(body, `id="otp"`) && secreto != "":
			est, body, loc = s.pedir("POST", accion(body), url.Values{"otp": {totp(secreto)}})
		default:
			return "", fmt.Errorf("paso inesperado del IdP: %d", est)
		}
	}
	if est != 302 || !strings.HasPrefix(loc, s.k.redirect) {
		return "", fmt.Errorf("sin redirect a la app: %d", est)
	}
	return s.canjear(loc, verifier)
}

// errOIDC: el IdP rechazó la autorización (error en el redirect a la app).
var errOIDC = errors.New("error OIDC")

// reauth: prompt=none con la sesión SSO (selección de empresa, H-IDN-10).
func (s *sesion) reauth(scope string) (string, error) {
	u, verifier := s.urlAuth(scope, "&prompt=none")
	_, _, loc := s.pedir("GET", u, nil)
	if !strings.HasPrefix(loc, s.k.redirect) {
		return "", errors.New("sin redirect a la app")
	}
	if l, _ := url.Parse(loc); l != nil && l.Query().Get("error") != "" {
		return "", fmt.Errorf("%w %s", errOIDC, l.Query().Get("error"))
	}
	return s.canjear(loc, verifier)
}

func (s *sesion) canjear(loc, verifier string) (string, error) {
	l, err := url.Parse(loc)
	if err != nil || l.Query().Get("code") == "" {
		return "", errors.New("redirect sin code")
	}
	pausa()
	res, err := s.k.http.PostForm(s.k.issuer+"/protocol/openid-connect/token", url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"sisventas-spa"}, "code": {l.Query().Get("code")},
		"redirect_uri": {s.k.redirect}, "code_verifier": {verifier},
	})
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&out) != nil {
		return "", fmt.Errorf("token: %d", res.StatusCode)
	}
	return out.AccessToken, nil
}

// totp RFC 6238 como Keycloak: el texto de totpSecret es la clave HMAC-SHA1.
func totp(secreto string) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(time.Now().Unix()/30))
	m := hmac.New(sha1.New, []byte(secreto))
	m.Write(msg[:])
	h := m.Sum(nil)
	o := h[len(h)-1] & 0xf
	bin := binary.BigEndian.Uint32(h[o:o+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", bin%1000000)
}

func aleatorio(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// --- la prueba ---

func TestIntegracion_TokensRealesKeycloak(t *testing.T) {
	k, secretoFact := entornoKC(t)
	ctx := t.Context()
	pol, err := auth.ParsePolitica([]byte(`
roles:
  empresa-admin: [ventas:anular, catalogo:leer]
  vendedor: [catalogo:leer]
servicios:
  svc-facturacion: [organizacion:leer-emisor]
`))
	if err != nil {
		t.Fatal(err)
	}
	v, err := auth.NewVerifier(ctx, auth.Config{
		Issuer: k.issuer, Audience: "sisventas-api", Leeway: 30 * time.Second, Algs: []string{"RS256", "ES256"},
		Refresco: 15 * time.Minute, RefrescoMin: 30 * time.Second, Politica: pol,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.Check(v).Fn(ctx); err != nil {
		t.Fatalf("JWKS real (discovery del issuer): %v", err)
	}

	verificar := func(t *testing.T, tok string) auth.Principal {
		t.Helper()
		p, err := v.Verify(ctx, tok)
		if err != nil {
			t.Fatalf("Verify: %v (motivo %s)", err, auth.Motivo(err))
		}
		return p
	}

	t.Run("vendedor_tenant_A", func(t *testing.T) {
		tok, err := k.nuevaSesion().login(kcVendA, k.preparar(kcVendA))
		if err != nil {
			t.Fatal(err)
		}
		p := verificar(t, tok)
		if p.TenantID != kcTenantA || !slices.Equal(p.Roles, []string{"vendedor"}) || p.Servicio ||
			p.Cliente != "sisventas-spa" || p.Email != kcVendA || !slices.Equal(p.Permisos, []string{"catalogo:leer"}) {
			t.Fatalf("principal: tenant=%v roles=%v servicio=%v cliente=%s permisos=%v", p.TenantID, p.Roles, p.Servicio, p.Cliente, p.Permisos)
		}
		if err := auth.Autorizar(auth.NewContext(ctx, p), "ventas:anular"); !errors.Is(err, auth.ErrPermiso) {
			t.Fatalf("vendedor no anula: %v", err)
		}
		// Otro aud configurado → 401 (el token es de sisventas-api).
		otro, err := auth.NewVerifier(ctx, auth.Config{Issuer: k.issuer, Audience: "otra-api", Algs: []string{"RS256"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := otro.Verify(ctx, tok); !errors.Is(err, auth.ErrAudiencia) {
			t.Fatalf("aud: %v", err)
		}
		partes := strings.Split(tok, ".")
		if _, err := v.Verify(ctx, partes[0]+"."+partes[1]+"."+base64.RawURLEncoding.EncodeToString([]byte("firma-falsa"))); !errors.Is(err, auth.ErrFirma) {
			t.Fatalf("firma alterada: %v", err)
		}
	})

	t.Run("admin_tenant_B", func(t *testing.T) {
		tok, err := k.nuevaSesion().login(kcAdminB, k.preparar(kcAdminB))
		if err != nil {
			t.Fatal(err)
		}
		p := verificar(t, tok)
		if p.TenantID != kcTenantB || !slices.Equal(p.Roles, []string{"empresa-admin"}) {
			t.Fatalf("tenant=%v roles=%v", p.TenantID, p.Roles)
		}
		if err := auth.Autorizar(auth.NewContext(ctx, p), "ventas:anular"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("multiempresa_seleccion", func(t *testing.T) {
		s := k.nuevaSesion()
		tok, err := s.login(kcMulti, k.preparar(kcMulti))
		if err != nil {
			t.Fatal(err)
		}
		// Antes de elegir: tenant vacío → 401 (IDN-R1).
		if _, err := v.Verify(ctx, tok); !errors.Is(err, auth.ErrTenant) {
			t.Fatalf("sin elegir empresa: %v", err)
		}
		// organization:* da 0 o 2 claves (o el IdP lo rechaza): nunca una empresa.
		switch comodin, err := s.reauth("openid organization:*"); {
		case err == nil:
			if _, err := v.Verify(ctx, comodin); !errors.Is(err, auth.ErrTenant) {
				t.Fatalf("organization:*: %v", err)
			}
		case errors.Is(err, errOIDC):
			t.Logf("organization:* rechazado por el IdP (%v): tampoco da una empresa", err)
		default:
			t.Fatalf("organization:*: %v", err)
		}
		for _, c := range []struct {
			tid uuid.UUID
			rol string
		}{{kcTenantB, "vendedor"}, {kcTenantA, "empresa-admin"}} {
			tok, err := s.reauth("openid organization:" + c.tid.String())
			if err != nil {
				t.Fatal(err)
			}
			p := verificar(t, tok)
			if p.TenantID != c.tid || !slices.Equal(p.Roles, []string{c.rol}) {
				t.Fatalf("elige %v: tenant=%v roles=%v", c.tid, p.TenantID, p.Roles)
			}
		}
	})

	t.Run("platform_admin", func(t *testing.T) {
		tok, err := k.nuevaSesion().login(kcPlataforma, k.preparar(kcPlataforma))
		if err != nil {
			t.Fatal(err)
		}
		p := verificar(t, tok)
		if p.TenantID != uuid.Nil || !p.Tiene(auth.RolPlataforma) {
			t.Fatalf("tenant=%v roles=%v", p.TenantID, p.Roles)
		}
		if err := auth.Autorizar(auth.NewContext(ctx, p)); !errors.Is(err, auth.ErrSinEmpresa) {
			t.Fatalf("APIs de empresa → 403: %v", err)
		}
	})

	t.Run("svc_facturacion_client_credentials", func(t *testing.T) {
		ts, err := auth.NuevoTokenSource(auth.ConfigServicio{
			TokenURL: k.issuer + "/protocol/openid-connect/token", ClientID: "svc-facturacion", ClientSecret: secretoFact,
		})
		if err != nil {
			t.Fatal(err)
		}
		pausa()
		tok, err := ts.Token(ctx)
		if err != nil {
			t.Fatal(err)
		}
		p := verificar(t, tok)
		if !p.Servicio || p.Cliente != "svc-facturacion" || p.TenantID != uuid.Nil || len(p.Roles) != 0 ||
			!slices.Equal(p.Permisos, []string{"organizacion:leer-emisor"}) {
			t.Fatalf("principal: %+v", p)
		}
		if t2, _ := ts.Token(ctx); t2 != tok {
			t.Fatal("el token de servicio no quedó en caché")
		}
		sctx, err := auth.ConTenantDeServicio(auth.NewContext(ctx, p), kcTenantA)
		if err != nil || sctx == nil {
			t.Fatalf("tenant explícito del servicio: %v", err)
		}
	})
}
