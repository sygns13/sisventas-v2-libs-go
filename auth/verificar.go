package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/sygns13/sisventas-v2-libs-go/httpx"
)

const maxToken = 16 << 10 // un access token de Keycloak ocupa ~1-3 KiB

// algsAsimetricos son los únicos algoritmos que se pueden habilitar.
var algsAsimetricos = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"EdDSA": true,
}

type verificador struct {
	cfg    Config
	algs   []jose.SignatureAlgorithm
	claves *jwks
	ahora  func() time.Time
}

// NewVerifier crea el verificador e intenta cargar el JWKS (hasta 10 s). Si
// el IdP no responde no falla: reintenta en segundo plano cada RefrescoMin y
// Check informa "no listo" mientras tanto. ctx controla la vida del refresco
// en segundo plano (cancelarlo lo detiene). Devuelve error solo si la
// configuración es inválida.
func NewVerifier(ctx context.Context, cfg Config) (Verifier, error) {
	cfg, algs, err := validarConfig(cfg)
	if err != nil {
		return nil, err
	}
	v := &verificador{
		cfg:  cfg,
		algs: algs,
		claves: &jwks{
			http:        cfg.HTTPClient,
			issuer:      cfg.Issuer,
			url:         cfg.JWKSURL,
			refresco:    cfg.Refresco,
			refrescoMin: cfg.RefrescoMin,
			log:         cfg.Logger,
			ahora:       time.Now,
		},
		ahora: time.Now,
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := v.claves.refrescar(cctx); err != nil {
		cfg.Logger.WarnContext(ctx, "JWKS no disponible al iniciar; se reintenta en segundo plano",
			slog.Any("error", err))
	}
	go v.claves.bucle(ctx)
	return v, nil
}

func validarConfig(cfg Config) (Config, []jose.SignatureAlgorithm, error) {
	var errs []error
	if cfg.Issuer == "" {
		errs = append(errs, errors.New("issuer vacío"))
	}
	if cfg.Audience == "" {
		errs = append(errs, errors.New("audience vacía"))
	}
	if cfg.Leeway < 0 {
		errs = append(errs, errors.New("leeway negativo"))
	}
	if cfg.Refresco <= 0 {
		cfg.Refresco = 15 * time.Minute
	}
	if cfg.RefrescoMin <= 0 {
		cfg.RefrescoMin = 30 * time.Second
	}
	if len(cfg.Algs) == 0 {
		errs = append(errs, errors.New("algs vacío"))
	}
	algs := make([]jose.SignatureAlgorithm, 0, len(cfg.Algs))
	for _, a := range cfg.Algs {
		a = strings.TrimSpace(a)
		if !algsAsimetricos[a] {
			errs = append(errs, fmt.Errorf("algoritmo %q no permitido (solo asimétricos)", a))
			continue
		}
		algs = append(algs, jose.SignatureAlgorithm(a))
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = httpx.NewClient(10 * time.Second)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if len(errs) > 0 {
		return cfg, nil, fmt.Errorf("auth: configuración inválida: %w", errors.Join(errs...))
	}
	return cfg, algs, nil
}

// claimsToken: claims registrados + los del realm sisventas (design §2.1).
type claimsToken struct {
	jwt.Claims
	Typ string `json:"typ"`
	Azp string `json:"azp"`
	// ClientID: solo en tokens client_credentials (mapper del scope
	// service_account de Keycloak).
	ClientID string          `json:"client_id"`
	Email    string          `json:"email"`
	Roles    []string        `json:"roles"`
	Tenant   json.RawMessage `json:"tenant"`
}

type valorTenant struct {
	ResourceAccess map[string]struct {
		Roles []string `json:"roles"`
	} `json:"resource_access"`
}

func (v *verificador) Verify(ctx context.Context, raw string) (Principal, error) {
	if raw == "" {
		return Principal{}, ErrSinToken
	}
	if len(raw) > maxToken {
		return Principal{}, errorf(ErrMalFormado, "más de %d bytes", maxToken)
	}
	kid, alg, err := cabecera(raw)
	if err != nil {
		return Principal{}, err
	}
	if !slices.Contains(v.algs, jose.SignatureAlgorithm(alg)) {
		return Principal{}, errorf(ErrAlgoritmo, "%q", alg)
	}
	jws, err := jose.ParseSignedCompact(raw, v.algs)
	if err != nil {
		return Principal{}, errorf(ErrMalFormado, "%v", err)
	}
	if kid == "" {
		return Principal{}, errorf(ErrFirma, "sin kid")
	}
	clave, err := v.claves.clave(ctx, kid, alg)
	if err != nil {
		return Principal{}, err
	}
	// Nunca se usa la clave embebida en la cabecera (jwk/jku/x5u): solo el JWKS.
	payload, err := jws.Verify(clave)
	if err != nil {
		return Principal{}, errorf(ErrFirma, "%v", err)
	}
	var c claimsToken
	dec := json.NewDecoder(bytes.NewReader(payload))
	if err := dec.Decode(&c); err != nil {
		return Principal{}, errorf(ErrMalFormado, "claims: %v", err)
	}
	if err := v.validarRegistrados(c); err != nil {
		return Principal{}, err
	}
	return v.principal(c)
}

// cabecera lee kid y alg sin verificar (solo para elegir la clave y dar un
// motivo preciso; la firma se verifica después).
func cabecera(raw string) (kid, alg string, err error) {
	h, _, ok := strings.Cut(raw, ".")
	if !ok || strings.Count(raw, ".") != 2 {
		return "", "", errorf(ErrMalFormado, "no es un JWS compacto")
	}
	b, err := base64.RawURLEncoding.DecodeString(h)
	if err != nil {
		return "", "", errorf(ErrMalFormado, "cabecera: %v", err)
	}
	var cab struct {
		Kid string `json:"kid"`
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(b, &cab); err != nil {
		return "", "", errorf(ErrMalFormado, "cabecera: %v", err)
	}
	return cab.Kid, cab.Alg, nil
}

func (v *verificador) validarRegistrados(c claimsToken) error {
	if c.Expiry == nil {
		return errorf(ErrMalFormado, "sin exp")
	}
	if c.Subject == "" {
		return errorf(ErrMalFormado, "sin sub")
	}
	// Keycloak: typ = Bearer en el access token (ID = id_token, Refresh…).
	if c.Typ != "" && !strings.EqualFold(c.Typ, "Bearer") {
		return errorf(ErrMalFormado, "typ %q no es un access token", c.Typ)
	}
	err := c.ValidateWithLeeway(jwt.Expected{
		Issuer:      v.cfg.Issuer,
		AnyAudience: jwt.Audience{v.cfg.Audience},
		Time:        v.ahora(),
	}, v.cfg.Leeway)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, jwt.ErrExpired):
		return errorf(ErrVencido, "exp %s", c.Expiry.Time().UTC().Format(time.RFC3339))
	case errors.Is(err, jwt.ErrNotValidYet), errors.Is(err, jwt.ErrIssuedInTheFuture):
		return errorf(ErrNoVigente, "%v", err)
	case errors.Is(err, jwt.ErrInvalidIssuer):
		return errorf(ErrIssuer, "%q", c.Issuer)
	case errors.Is(err, jwt.ErrInvalidAudience):
		return errorf(ErrAudiencia, "%v", []string(c.Audience))
	default:
		return errorf(ErrMalFormado, "%v", err)
	}
}

func (v *verificador) principal(c claimsToken) (Principal, error) {
	p := Principal{
		Sub:     c.Subject,
		Email:   c.Email,
		Cliente: c.Azp,
		Expira:  c.Expiry.Time(),
	}
	tenants, err := clavesTenant(c.Tenant)
	if err != nil {
		return Principal{}, err
	}

	servicio := strings.HasPrefix(c.Azp, PrefijoServicio)
	switch {
	case servicio && c.ClientID != c.Azp:
		// Keycloak pone client_id (scope service_account) solo en los tokens
		// client_credentials: sin él, es un token de usuario emitido para un
		// cliente svc-* (no debe darse, R133) y no recibe permisos de servicio.
		return Principal{}, errorf(ErrServicio, "azp %q sin client_id igual", c.Azp)
	case !servicio && c.ClientID != "":
		// Cuenta de servicio de un cliente fuera de la convención svc-*.
		return Principal{}, errorf(ErrServicio, "client_id %q sin el prefijo %s", c.ClientID, PrefijoServicio)
	case servicio:
		// Cuenta de servicio (R121): sin tenant ni roles; permisos por azp.
		if len(tenants) > 0 {
			return Principal{}, errorf(ErrTenant, "token de servicio con claim tenant")
		}
		p.Servicio = true
		p.Permisos = v.cfg.Politica.permisosServicio(c.Azp)
		return p, nil
	}

	plataforma := slices.Contains(c.Roles, RolPlataforma)
	roles := slices.Clone(c.Roles)
	switch len(tenants) {
	case 0:
		if !plataforma {
			return Principal{}, errorf(ErrTenant, "sin empresa (IDN-R1)")
		}
	case 1:
		if plataforma {
			// H-IDN-01: el token de platform-admin no lleva empresa (R131).
			return Principal{}, errorf(ErrTenant, "%s con empresa", RolPlataforma)
		}
		for id, valor := range tenants {
			tid, err := uuid.Parse(id)
			if err != nil || tid == uuid.Nil || tid.String() != id {
				return Principal{}, errorf(ErrTenant, "clave %q no es un UUID canónico", id)
			}
			var vt valorTenant
			if err := json.Unmarshal(valor, &vt); err != nil {
				return Principal{}, errorf(ErrTenant, "valor de tenant: %v", err)
			}
			p.TenantID = tid
			roles = append(roles, vt.ResourceAccess[v.cfg.Audience].Roles...)
		}
	default:
		return Principal{}, errorf(ErrTenant, "%d empresas; se espera exactamente una (IDN-R1)", len(tenants))
	}
	slices.Sort(roles)
	p.Roles = slices.Compact(roles)
	p.Permisos = v.cfg.Politica.permisosRoles(p.Roles)
	return p, nil
}

// clavesTenant interpreta el claim tenant: ausente o null = sin empresas;
// debe ser un objeto {tenant_id: {...}}.
func clavesTenant(raw json.RawMessage) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, errorf(ErrTenant, "no es un objeto: %v", err)
	}
	return m, nil
}

// Check para /health/ready: falla mientras no haya claves cargadas.
func Check(v Verifier) httpx.Check {
	return httpx.Check{Name: "jwks", Fn: func(context.Context) error {
		if vv, ok := v.(*verificador); ok && !vv.claves.cargadas() {
			return ErrJWKS
		}
		return nil
	}}
}

// ExtraerBearer lee el token de la cabecera "Authorization: Bearer <token>"
// (esquema sin distinguir mayúsculas, RFC 6750 §2.1): ErrSinToken si falta,
// ErrMalFormado si no es Bearer. Lo usan HTTPMiddleware, los interceptores
// gRPC y authz.
func ExtraerBearer(h string) (string, error) {
	if h == "" {
		return "", ErrSinToken
	}
	esquema, tok, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(esquema, "Bearer") || strings.TrimSpace(tok) == "" {
		return "", errorf(ErrMalFormado, "Authorization no es Bearer")
	}
	return strings.TrimSpace(tok), nil
}
