// Package kc obtiene tokens REALES del Keycloak del compose para pruebas de
// integración y e2e (02-identidad T5/T6, R135): login de navegador con
// Authorization Code + PKCE S256 contra el formulario del IdP (paso
// Organization, TOTP si lo pide), selección de empresa con prompt=none y la
// Admin API para preparar a los usuarios SINTÉTICOS de la semilla
// (identidad/pruebas/semilla.js; solo local/CI).
//
// Es el login de identidad/pruebas/lib.js portado a Go. Las contraseñas se
// ponen al azar en cada corrida (Preparar); no se imprime ningún token ni
// secreto. Las peticiones a la URL pública llevan una pausa de 250 ms para no
// chocar con sv-ratelimit-login (5/s por IP, ráfaga 10).
//
// Uso:
//
//	k := kc.Nuevo(t, "https://auth.sisventas.localhost/realms/sisventas", nil)
//	tok := k.Token(t, kc.VendA) // vendedor de la empresa A
package kc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: TOTP RFC 6238 usa HMAC-SHA1 (lo exige Keycloak)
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
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Datos SINTÉTICOS de identidad/pruebas/semilla.js (solo local/CI).
var (
	TenantA = uuid.MustParse("01938f00-0000-7000-8000-00000000e00a")
	TenantB = uuid.MustParse("01938f00-0000-7000-8000-00000000e00b")
)

// Usuarios de la semilla.
const (
	VendA      = "vend-a@a.test"     // vendedor en A
	AdminB     = "admin-b@b.test"    // empresa-admin en B
	AlmacenB   = "almacen-b@b.test"  // almacenero en B
	Multi      = "multi@x.test"      // empresa-admin en A y vendedor en B
	Plataforma = "plataforma@x.test" // platform-admin (TOTP siempre)
)

// Cliente público del SPA (H-IDN-01).
const ClienteSPA = "sisventas-spa"

// ErrOIDC: el IdP rechazó la autorización (error en el redirect a la app).
var ErrOIDC = errors.New("error OIDC")

// Keycloak del compose.
type Keycloak struct {
	Issuer   string // https://auth.<dominio>/realms/sisventas
	Base     string // https://auth.<dominio>
	Redirect string // https://app.<dominio>/
	Realm    string // sisventas

	http  *http.Client
	admin string // token de admin (realm master)
}

// Nuevo prepara el acceso al IdP de issuer con las credenciales de admin de
// SV_IDP_ADMIN_USER y SV_IDP_ADMIN_PASSWORD (plataforma/.env, solo en el
// entorno del proceso). cli puede resolver *.<dominio> a mano (Windows);
// nil = cliente por defecto con timeout de 20 s.
func Nuevo(t testing.TB, issuer string, cli *http.Client) *Keycloak {
	t.Helper()
	for _, k := range []string{"SV_IDP_ADMIN_USER", "SV_IDP_ADMIN_PASSWORD"} {
		if os.Getenv(k) == "" {
			t.Fatalf("falta la variable %s (plataforma/.env)", k)
		}
	}
	base, realm, ok := strings.Cut(issuer, "/realms/")
	if !ok || realm == "" {
		t.Fatalf("issuer sin /realms/<realm>: %s", issuer)
	}
	dominio := strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "auth.")
	if cli == nil {
		cli = &http.Client{Timeout: 20 * time.Second}
	}
	k := &Keycloak{Issuer: issuer, Base: base, Redirect: "https://app." + dominio + "/", Realm: realm, http: cli}
	k.admin = k.tokenAdmin(t)
	return k
}

// Pausa entre peticiones a la URL pública (sv-ratelimit-login).
func Pausa() { time.Sleep(250 * time.Millisecond) }

func (k *Keycloak) tokenAdmin(t testing.TB) string {
	t.Helper()
	Pausa()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, k.Base+"/realms/master/protocol/openid-connect/token",
		strings.NewReader(url.Values{
			"grant_type": {"password"}, "client_id": {"admin-cli"},
			"username": {os.Getenv("SV_IDP_ADMIN_USER")}, "password": {os.Getenv("SV_IDP_ADMIN_PASSWORD")},
		}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := k.http.Do(req)
	if err != nil {
		t.Fatalf("token de admin: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&out) != nil {
		t.Fatalf("token de admin: estado %d", res.StatusCode)
	}
	return out.AccessToken
}

// Admin llama a la Admin API del realm (ruta relativa a
// /admin/realms/<realm>) y decodifica la respuesta en v si no es nil.
// Devuelve el estado HTTP.
func (k *Keycloak) Admin(t testing.TB, metodo, ruta string, cuerpo, v any) int {
	t.Helper()
	var r io.Reader
	if cuerpo != nil {
		b, err := json.Marshal(cuerpo)
		if err != nil {
			t.Fatal(err)
		}
		r = strings.NewReader(string(b))
	}
	Pausa()
	req, _ := http.NewRequestWithContext(t.Context(), metodo, k.Base+"/admin/realms/"+k.Realm+ruta, r)
	req.Header.Set("Authorization", "Bearer "+k.admin)
	req.Header.Set("Content-Type", "application/json")
	res, err := k.http.Do(req)
	if err != nil {
		t.Fatalf("admin %s %s: %v", metodo, ruta, err)
	}
	defer func() { _ = res.Body.Close() }()
	if v != nil {
		_ = json.NewDecoder(res.Body).Decode(v)
	}
	return res.StatusCode
}

// Preparar deja al usuario de la semilla con una contraseña nueva al azar,
// sin bloqueo por fuerza bruta y sin OTP configurado (prepararUsuario de
// lib.js). Devuelve la contraseña.
func (k *Keycloak) Preparar(t testing.TB, email string) string {
	t.Helper()
	var us []struct {
		ID string `json:"id"`
	}
	k.Admin(t, http.MethodGet, "/users?exact=true&username="+url.QueryEscape(email), nil, &us)
	if len(us) != 1 {
		t.Fatalf("falta %s: ¿corrió semilla.js (task k6 -- semilla.js en identidad)?", email)
	}
	id := us[0].ID
	pass := "Sv9!" + Aleatorio(12)
	if c := k.Admin(t, http.MethodPut, "/users/"+id+"/reset-password",
		map[string]any{"type": "password", "value": pass, "temporary": false}, nil); c != http.StatusNoContent {
		t.Fatalf("reset-password %s: %d", email, c)
	}
	k.Admin(t, http.MethodDelete, "/attack-detection/brute-force/users/"+id, nil, nil)
	var creds []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}
	k.Admin(t, http.MethodGet, "/users/"+id+"/credentials", nil, &creds)
	for _, c := range creds {
		if c.Type == "otp" {
			k.Admin(t, http.MethodDelete, "/users/"+id+"/credentials/"+c.ID, nil, nil)
		}
	}
	return pass
}

// Token prepara al usuario e inicia sesión: devuelve su access token (falla
// la prueba si no puede).
func (k *Keycloak) Token(t testing.TB, email string) string {
	t.Helper()
	tok, err := k.NuevaSesion(t).Login(email, k.Preparar(t, email))
	if err != nil {
		t.Fatalf("login %s: %v", email, err)
	}
	return tok
}

// Sesion es un navegador (cookies) contra el IdP.
type Sesion struct {
	k   *Keycloak
	t   testing.TB
	cli *http.Client
	// Secreto TOTP del usuario si ya lo tiene configurado (p. ej. al
	// completar una invitación con CONFIGURE_TOTP); Login lo usa para el
	// paso otp y lo guarda aquí cuando configura uno nuevo.
	Secreto string
}

// NuevaSesion abre un navegador sin cookies.
func (k *Keycloak) NuevaSesion(t testing.TB) *Sesion {
	jar, _ := cookiejar.New(nil)
	return &Sesion{k: k, t: t, cli: &http.Client{
		Transport: k.http.Transport, Jar: jar, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (s *Sesion) pedir(metodo, u string, form url.Values) (int, string, string, error) {
	Pausa()
	var r io.Reader
	if form != nil {
		r = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(s.t.Context(), metodo, u, r)
	if err != nil {
		return 0, "", "", err
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, err := s.cli.Do(req)
	if err != nil {
		return 0, "", "", fmt.Errorf("%s %s: %w", metodo, u, err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, string(b), res.Header.Get("Location"), nil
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

func (s *Sesion) urlAuth(scope, extra string) (string, string) {
	verifier := Aleatorio(32)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {ClienteSPA}, "redirect_uri": {s.k.Redirect}, "scope": {scope},
		"state": {Aleatorio(12)}, "nonce": {Aleatorio(12)}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
	}
	return s.k.Issuer + "/protocol/openid-connect/auth?" + q.Encode() + extra, verifier
}

// Login: formulario (identity-first si hay organizaciones, R55), TOTP si lo
// pide (lo configura si hace falta; con uno ya configurado usa s.Secreto) y
// canje del code. Devuelve el access
// token.
func (s *Sesion) Login(email, pass string) (string, error) {
	u, verifier := s.urlAuth("openid", "")
	est, body, _, err := s.pedir(http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	if est != http.StatusOK {
		return "", fmt.Errorf("auth: %d", est)
	}
	var loc string
	if !strings.Contains(body, `name="password"`) { // paso Organization: primero el email
		est, body, _, err = s.pedir(http.MethodPost, accion(body), url.Values{"username": {email}})
		if err != nil {
			return "", err
		}
		if est != http.StatusOK || !strings.Contains(body, `name="password"`) {
			return "", fmt.Errorf("paso de email: %d", est)
		}
		est, body, loc, err = s.pedir(http.MethodPost, accion(body), url.Values{"password": {pass}, "credentialId": {""}})
	} else {
		est, body, loc, err = s.pedir(http.MethodPost, accion(body), url.Values{"username": {email}, "password": {pass}, "credentialId": {""}})
	}
	if err != nil {
		return "", err
	}
	secreto := s.Secreto
	for range 6 {
		if est == http.StatusFound {
			if strings.HasPrefix(loc, s.k.Redirect) {
				break
			}
			if est, body, loc, err = s.pedir(http.MethodGet, loc, nil); err != nil {
				return "", err
			}
			continue
		}
		switch {
		case est == http.StatusOK && reTOTP.MatchString(body):
			m := reValor.FindStringSubmatch(reTOTP.FindString(body))
			if m == nil {
				return "", errors.New("totpSecret sin valor")
			}
			secreto = html.UnescapeString(m[1])
			s.Secreto = secreto
			est, body, loc, err = s.pedir(http.MethodPost, accion(body), url.Values{
				"totp": {TOTP(secreto, time.Now())}, "totpSecret": {secreto}, "userLabel": {"prueba"}, "mode": {"manual"},
			})
		case est == http.StatusOK && strings.Contains(body, `id="otp"`) && secreto != "":
			est, body, loc, err = s.pedir(http.MethodPost, accion(body), url.Values{"otp": {TOTP(secreto, time.Now())}})
		default:
			return "", fmt.Errorf("paso inesperado del IdP: %d", est)
		}
		if err != nil {
			return "", err
		}
	}
	if est != http.StatusFound || !strings.HasPrefix(loc, s.k.Redirect) {
		return "", fmt.Errorf("sin redirect a la app: %d", est)
	}
	return s.canjear(loc, verifier)
}

// Reauth: prompt=none con la sesión SSO (selección de empresa, H-IDN-10),
// p. ej. scope "openid organization:<tenant_id>".
func (s *Sesion) Reauth(scope string) (string, error) {
	u, verifier := s.urlAuth(scope, "&prompt=none")
	_, _, loc, err := s.pedir(http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(loc, s.k.Redirect) {
		return "", errors.New("sin redirect a la app")
	}
	if l, _ := url.Parse(loc); l != nil && l.Query().Get("error") != "" {
		return "", fmt.Errorf("%w %s", ErrOIDC, l.Query().Get("error"))
	}
	return s.canjear(loc, verifier)
}

func (s *Sesion) canjear(loc, verifier string) (string, error) {
	l, err := url.Parse(loc)
	if err != nil || l.Query().Get("code") == "" {
		return "", errors.New("redirect sin code")
	}
	Pausa()
	req, err := http.NewRequestWithContext(s.t.Context(), http.MethodPost, s.k.Issuer+"/protocol/openid-connect/token",
		strings.NewReader(url.Values{
			"grant_type": {"authorization_code"}, "client_id": {ClienteSPA}, "code": {l.Query().Get("code")},
			"redirect_uri": {s.k.Redirect}, "code_verifier": {verifier},
		}.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := s.k.http.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&out) != nil {
		return "", fmt.Errorf("token: %d", res.StatusCode)
	}
	return out.AccessToken, nil
}

// TOTP RFC 6238 (30 s, 6 dígitos, HMAC-SHA1) como Keycloak: el texto de
// totpSecret es la clave HMAC.
func TOTP(secreto string, ahora time.Time) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(ahora.Unix()/30)) //nolint:gosec // G115: tiempo positivo
	m := hmac.New(sha1.New, []byte(secreto))
	m.Write(msg[:])
	h := m.Sum(nil)
	o := h[len(h)-1] & 0xf
	bin := binary.BigEndian.Uint32(h[o:o+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", bin%1000000)
}

// Aleatorio devuelve n bytes al azar en base64url sin relleno.
func Aleatorio(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
