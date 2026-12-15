// Package testkit es el kit de pruebas de seguridad de libs-go/auth
// (02-identidad design §8): un IdP falso (discovery, JWKS con rotación y
// client_credentials sobre httptest), constructores de tokens con la forma
// de los de Keycloak (design §2.1) y Suite, la batería de casos que todo
// servicio corre contra sus endpoints protegidos.
//
//	idp := testkit.NuevoIdP(t)
//	v, _ := auth.NewVerifier(t.Context(), idp.Config())
//	testkit.Suite{
//		IdP:        idp,
//		Llamar:     testkit.LlamadaHTTP(handler, "POST", "/ventas/x/anular"),
//		Valido:     idp.Usuario(testkit.TenantA, "empresa-admin"),
//		SinPermiso: idp.Usuario(testkit.TenantA, "vendedor"),
//	}.Ejecutar(t)
package testkit

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
)

const (
	// Audience del API (cliente sisventas-api).
	Audience = "sisventas-api"
	// ClienteSPA es el azp de los tokens de usuario.
	ClienteSPA = "sisventas-spa"
	realm      = "/realms/sisventas"
)

// Tenants sintéticos (los mismos de libs-go/testkit).
var (
	TenantA = uuid.MustParse("0193a1c0-0000-7000-8000-00000000000a")
	TenantB = uuid.MustParse("0193a1c0-0000-7000-8000-00000000000b")
)

// IdP falso: sirve ${Issuer}/.well-known/openid-configuration, el JWKS y el
// endpoint de token (client_credentials) sobre httptest. Firma con RS256 o
// ES256 y permite rotar y retirar claves.
type IdP struct {
	// Issuer = URL del servidor + /realms/sisventas.
	Issuer string
	// VidaToken de los tokens emitidos (por defecto 10 min, IDN-NF1).
	VidaToken time.Duration
	// RefrescoMin que usa Config (por defecto 1 ms, para que la rotación
	// se vea al instante; el límite real se prueba en auth).
	RefrescoMin time.Duration

	srv *httptest.Server
	t   testing.TB

	mu          sync.Mutex
	publicadas  []*clave
	activa      *clave
	noPublicada *clave
	clientes    map[string]string
	caido       bool

	peticionesJWKS  atomic.Int64
	peticionesToken atomic.Int64
}

type clave struct {
	kid    string
	alg    jose.SignatureAlgorithm
	priv   crypto.Signer
	signer jose.Signer
}

// NuevoIdP levanta el IdP falso (se cierra al terminar la prueba) con una
// clave RS256 activa.
func NuevoIdP(t testing.TB) *IdP {
	t.Helper()
	i := &IdP{VidaToken: 10 * time.Minute, RefrescoMin: time.Millisecond, t: t, clientes: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+realm+"/.well-known/openid-configuration", i.discovery)
	mux.HandleFunc("GET "+realm+"/protocol/openid-connect/certs", i.certs)
	mux.HandleFunc("POST "+realm+"/protocol/openid-connect/token", i.token)
	i.srv = httptest.NewServer(mux)
	t.Cleanup(i.srv.Close)
	i.Issuer = i.srv.URL + realm
	i.activa = i.nuevaClave(jose.RS256)
	i.publicadas = []*clave{i.activa}
	return i
}

// Config del verificador apuntando a este IdP (Leeway 30 s, RS256/ES256).
func (i *IdP) Config() auth.Config {
	return auth.Config{
		Issuer:      i.Issuer,
		Audience:    Audience,
		Leeway:      30 * time.Second,
		Algs:        []string{"RS256", "ES256"},
		Refresco:    time.Hour,
		RefrescoMin: i.RefrescoMin,
		HTTPClient:  i.srv.Client(),
	}
}

// URL base del servidor; TokenURL el endpoint de client_credentials;
// JWKSURL el del JWKS.
func (i *IdP) URL() string      { return i.srv.URL }
func (i *IdP) TokenURL() string { return i.Issuer + "/protocol/openid-connect/token" }
func (i *IdP) JWKSURL() string  { return i.Issuer + "/protocol/openid-connect/certs" }

// Rotar crea una clave nueva (RS256 o ES256), la publica y la deja activa.
// La anterior sigue publicada (solo para verificar). Devuelve su kid.
func (i *IdP) Rotar(alg jose.SignatureAlgorithm) string {
	c := i.nuevaClave(alg)
	i.mu.Lock()
	defer i.mu.Unlock()
	i.publicadas = append(i.publicadas, c)
	i.activa = c
	return c.kid
}

// Retirar deja de publicar la clave kid.
func (i *IdP) Retirar(kid string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	var quedan []*clave
	for _, c := range i.publicadas {
		if c.kid != kid {
			quedan = append(quedan, c)
		}
	}
	i.publicadas = quedan
}

// KIDActivo devuelve el kid de la clave con la que se firma.
func (i *IdP) KIDActivo() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.activa.kid
}

// Caer simula el IdP caído (true: discovery, JWKS y token responden 503).
func (i *IdP) Caer(caido bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.caido = caido
}

// PeticionesJWKS y PeticionesToken cuentan las llamadas recibidas.
func (i *IdP) PeticionesJWKS() int64  { return i.peticionesJWKS.Load() }
func (i *IdP) PeticionesToken() int64 { return i.peticionesToken.Load() }

// RegistrarCliente habilita client_credentials para id/secreto; los tokens
// emitidos son Servicio(id).
func (i *IdP) RegistrarCliente(id, secreto string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.clientes[id] = secreto
}

func (i *IdP) nuevaClave(alg jose.SignatureAlgorithm) *clave {
	i.t.Helper()
	var priv crypto.Signer
	var err error
	switch alg {
	case jose.RS256:
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case jose.ES256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		i.t.Fatalf("testkit: algoritmo %s no soportado", alg)
	}
	if err != nil {
		i.t.Fatalf("testkit: clave: %v", err)
	}
	kid := uuid.NewString()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: priv, KeyID: kid, Algorithm: string(alg)}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		i.t.Fatalf("testkit: firmante: %v", err)
	}
	return &clave{kid: kid, alg: alg, priv: priv, signer: s}
}

func (i *IdP) estaCaido(w http.ResponseWriter) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.caido {
		http.Error(w, "caído", http.StatusServiceUnavailable)
	}
	return i.caido
}

func (i *IdP) discovery(w http.ResponseWriter, _ *http.Request) {
	if i.estaCaido(w) {
		return
	}
	escribirJSON(w, map[string]string{
		"issuer":         i.Issuer,
		"jwks_uri":       i.JWKSURL(),
		"token_endpoint": i.TokenURL(),
	})
}

func (i *IdP) certs(w http.ResponseWriter, _ *http.Request) {
	i.peticionesJWKS.Add(1)
	if i.estaCaido(w) {
		return
	}
	i.mu.Lock()
	set := jose.JSONWebKeySet{}
	for _, c := range i.publicadas {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: c.priv.Public(), KeyID: c.kid, Algorithm: string(c.alg), Use: "sig"})
	}
	i.mu.Unlock()
	// Como Keycloak: también publica una clave de cifrado (use = enc), que
	// el verificador debe ignorar.
	set.Keys = append(set.Keys, jose.JSONWebKey{Key: claveCifrado().Public(), KeyID: "enc-1", Algorithm: "RSA-OAEP", Use: "enc"})
	escribirJSON(w, set)
}

var claveCifrado = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

// token atiende client_credentials (secreto por Basic o en el formulario).
func (i *IdP) token(w http.ResponseWriter, r *http.Request) {
	i.peticionesToken.Add(1)
	if i.estaCaido(w) {
		return
	}
	id, secreto, ok := r.BasicAuth()
	if !ok {
		id, secreto = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	i.mu.Lock()
	esperado, existe := i.clientes[id]
	i.mu.Unlock()
	if r.PostFormValue("grant_type") != "client_credentials" || !existe ||
		subtle.ConstantTimeCompare([]byte(secreto), []byte(esperado)) != 1 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		return
	}
	escribirJSON(w, map[string]any{
		"access_token": i.Firmar(i.Servicio(id)),
		"token_type":   "Bearer",
		"expires_in":   int(i.VidaToken.Seconds()),
	})
}

func escribirJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// Claims de un token; los constructores devuelven copias.
type Claims map[string]any

// Con devuelve una copia con k = v.
func (c Claims) Con(k string, v any) Claims {
	out := maps.Clone(c)
	if out == nil {
		out = Claims{}
	}
	out[k] = v
	return out
}

// Sin devuelve una copia sin k.
func (c Claims) Sin(k string) Claims {
	out := maps.Clone(c)
	delete(out, k)
	return out
}

// Vence devuelve una copia con exp = t.
func (c Claims) Vence(t time.Time) Claims { return c.Con("exp", t.Unix()) }

func (i *IdP) base() Claims {
	ahora := time.Now()
	return Claims{
		"iss": i.Issuer,
		"aud": []string{Audience, "account"},
		"sub": uuid.NewString(),
		"typ": "Bearer",
		"azp": ClienteSPA,
		"iat": ahora.Unix(),
		"exp": ahora.Add(i.VidaToken).Unix(),
		"sid": uuid.NewString(),
	}
}

// Usuario: token de un usuario con una empresa y sus roles en ella (R54).
func (i *IdP) Usuario(tid uuid.UUID, roles ...string) Claims {
	return i.base().
		Con("tenant", Tenant(map[uuid.UUID][]string{tid: roles})).
		Con("roles", []string{}).
		Con("email", "usuario@empresa.test").
		Con("name", "Usuario Prueba")
}

// Plataforma: token de un platform-admin (sin empresa).
func (i *IdP) Plataforma() Claims {
	return i.base().
		Con("roles", []string{auth.RolPlataforma}).
		Con("email", "plataforma@x.test")
}

// Servicio: token client_credentials de la cuenta azp (R121: aud =
// sisventas-api, sin tenant ni roles).
func (i *IdP) Servicio(azp string) Claims {
	ahora := time.Now()
	return Claims{
		"iss":       i.Issuer,
		"aud":       Audience,
		"sub":       uuid.NewString(),
		"typ":       "Bearer",
		"azp":       azp,
		"client_id": azp,
		"iat":       ahora.Unix(),
		"exp":       ahora.Add(i.VidaToken).Unix(),
	}
}

// Tenant arma el valor del claim tenant: {tenant_id: {resource_access:
// {sisventas-api: {roles}}, groups}}. Con más de una clave sirve para
// probar el rechazo (IDN-R1).
func Tenant(m map[uuid.UUID][]string) map[string]any {
	out := map[string]any{}
	for id, roles := range m {
		grupos := make([]string, 0, len(roles))
		for _, r := range roles {
			grupos = append(grupos, "/rol-"+r)
		}
		out[id.String()] = map[string]any{
			"resource_access": map[string]any{Audience: map[string]any{"roles": roles}},
			"groups":          grupos,
		}
	}
	return out
}

// Firmar firma c con la clave activa.
func (i *IdP) Firmar(c Claims) string {
	i.mu.Lock()
	k := i.activa
	i.mu.Unlock()
	return firmar(i.t, k.signer, c)
}

// FirmarNoPublicada firma con una clave cuyo kid nunca aparece en el JWKS.
func (i *IdP) FirmarNoPublicada(c Claims) string {
	i.mu.Lock()
	if i.noPublicada == nil {
		i.mu.Unlock()
		k := i.nuevaClave(jose.RS256)
		i.mu.Lock()
		i.noPublicada = k
	}
	k := i.noPublicada
	i.mu.Unlock()
	return firmar(i.t, k.signer, c)
}

// ConfusionDeClave firma con HS256 usando como secreto la clave pública
// activa (DER) y su kid: el ataque clásico de confusión de algoritmo.
func (i *IdP) ConfusionDeClave(c Claims) string {
	i.mu.Lock()
	k := i.activa
	i.mu.Unlock()
	der, err := x509.MarshalPKIXPublicKey(k.priv.Public())
	if err != nil {
		i.t.Fatalf("testkit: %v", err)
	}
	return FirmarHS256(i.t, der, k.kid, c)
}

// FirmarHS256 firma con HMAC (simula la falsificación con la clave
// simétrica del legado, H-03).
func FirmarHS256(t testing.TB, secreto []byte, kid string, c Claims) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT")
	if kid != "" {
		opts = opts.WithHeader("kid", kid)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: secreto}, opts)
	if err != nil {
		t.Fatalf("testkit: %v", err)
	}
	return firmar(t, s, c)
}

// SinFirma arma un token con alg none y firma vacía.
func SinFirma(t testing.TB, c Claims) string {
	t.Helper()
	cab := b64(t, map[string]string{"alg": "none", "typ": "JWT"})
	return cab + "." + b64(t, c) + "."
}

// Alterar cambia el payload de tok por c conservando cabecera y firma.
func Alterar(t testing.TB, tok string, c Claims) string {
	t.Helper()
	partes := strings.Split(tok, ".")
	if len(partes) != 3 {
		t.Fatalf("testkit: token sin 3 partes")
	}
	return partes[0] + "." + b64(t, c) + "." + partes[2]
}

func firmar(t testing.TB, s jose.Signer, c Claims) string {
	t.Helper()
	payload, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("testkit: claims: %v", err)
	}
	obj, err := s.Sign(payload)
	if err != nil {
		t.Fatalf("testkit: firmar: %v", err)
	}
	tok, err := obj.CompactSerialize()
	if err != nil {
		t.Fatalf("testkit: serializar: %v", err)
	}
	return tok
}

func b64(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("testkit: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// String para depurar (sin claves privadas).
func (i *IdP) String() string {
	return fmt.Sprintf("IdP falso %s (kid activo %s)", i.Issuer, i.KIDActivo())
}
