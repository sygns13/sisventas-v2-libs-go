// Package auth valida los access tokens JWT del IdP (ADR-019, 02-identidad
// design §5) y autoriza por permiso (matriz rol → permiso, requirements §5.1).
//
// Cada servicio vuelve a validar el JWT aunque la petición venga por Traefik
// (defensa en profundidad): firma asimétrica con el JWKS del IdP en caché,
// iss, aud (debe contener Audience), exp/nbf con tolerancia y el claim
// tenant con exactamente una empresa (R54). Las cabeceras X-* del borde no
// se usan para decidir nada. HTTPMiddleware y los interceptores gRPC cuentan
// cada verificación en sv.auth.verificaciones{resultado, motivo, transporte}.
//
// Uso típico en un servicio HTTP:
//
//	cfg, _ := config.Load[auth.Config]("SV_IDP")
//	cfg.Politica = auth.MustPolitica(politicas, "politica.yaml")
//	v, _ := auth.NewVerifier(ctx, cfg)
//	r.Use(auth.HTTPMiddleware(v))
//	r.With(auth.Require("ventas:anular")).Post("/ventas/{id}/anular", h)
//
// Después de HTTPMiddleware el tenant del token queda en el contexto
// (tenant.With), así que datos.InTenantTx lo toma de ahí, nunca de la
// petición (IDN-R2).
package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"
)

const (
	// RolPlataforma es el rol de realm de los usuarios de plataforma: su
	// token no lleva empresa y las APIs de empresa lo rechazan (403).
	RolPlataforma = "platform-admin"
	// PrefijoServicio identifica los tokens de cuentas de servicio
	// (client_credentials): azp = svc-<servicio> (R121).
	PrefijoServicio = "svc-"
)

// Config del verificador. Se carga con config.Load[auth.Config]("SV_IDP").
type Config struct {
	// Issuer esperado en iss (URL pública del realm), p. ej.
	// https://auth.<dominio>/realms/sisventas.
	Issuer string `env:"ISSUER" required:"true"`
	// Audience que aud debe contener; también es el cliente cuyos roles se
	// leen de tenant[tenant_id].resource_access.
	Audience string `env:"AUDIENCE" default:"sisventas-api"`
	// Leeway: tolerancia de reloj para exp, nbf e iat.
	Leeway time.Duration `env:"LEEWAY" default:"30s"`
	// Algs permitidos; solo asimétricos (nunca HS* ni none).
	Algs []string `env:"ALGS" default:"RS256,ES256"`
	// JWKSURL opcional: dentro de Docker, la URL interna del JWKS (p. ej.
	// http://keycloak:8080/realms/sisventas/protocol/openid-connect/certs).
	// Vacía = jwks_uri de ${Issuer}/.well-known/openid-configuration.
	JWKSURL string `env:"JWKS_URL"`
	// Refresco periódico del JWKS.
	Refresco time.Duration `env:"JWKS_REFRESCO" default:"15m"`
	// RefrescoMin: intervalo mínimo entre descargas al ver un kid
	// desconocido (o mientras el JWKS no se pudo cargar).
	RefrescoMin time.Duration `env:"JWKS_REFRESCO_MIN" default:"30s"`

	// Politica rol/servicio → permisos; nil = ningún permiso (Require
	// rechaza todo lo que pida permisos).
	Politica *Politica `env:"-"`
	// HTTPClient para discovery y JWKS; nil = cliente con timeout de 10 s.
	HTTPClient *http.Client `env:"-"`
	// Logger; nil = slog.Default().
	Logger *slog.Logger `env:"-"`
}

// Principal es el sujeto autenticado de la petición.
type Principal struct {
	Sub string
	// TenantID es la ÚNICA clave del claim tenant. uuid.Nil solo para
	// platform-admin y para cuentas de servicio (su tenant viaja como
	// parámetro explícito: ConTenantDeServicio).
	TenantID uuid.UUID
	// Roles: tenant[TenantID].resource_access[Audience].roles ∪ roles de
	// realm; ordenados y sin repetir. Vacío en cuentas de servicio.
	Roles []string
	Email string
	// Servicio es true en tokens client_credentials (azp = svc-*).
	Servicio bool
	// Cliente es el azp (cliente OIDC que pidió el token).
	Cliente string
	// Permisos concedidos por la Politica; ordenados y sin repetir.
	Permisos []string
	// Expira es el exp del token (p. ej. para cerrar un WebSocket).
	Expira time.Time
}

// Tiene informa si el principal tiene el rol.
func (p Principal) Tiene(rol string) bool {
	_, ok := slices.BinarySearch(p.Roles, rol)
	return ok
}

// Puede informa si el principal tiene todos los permisos.
func (p Principal) Puede(perms ...string) bool {
	for _, perm := range perms {
		if _, ok := slices.BinarySearch(p.Permisos, perm); !ok {
			return false
		}
	}
	return true
}

// Verifier valida un access token y devuelve su Principal.
type Verifier interface {
	Verify(ctx context.Context, raw string) (Principal, error)
}

// Errores de verificación. Verify los envuelve con detalle (errors.Is);
// Motivo los convierte en una etiqueta de métrica.
var (
	ErrSinToken       = errors.New("auth: sin token")
	ErrMalFormado     = errors.New("auth: token mal formado")
	ErrAlgoritmo      = errors.New("auth: algoritmo no permitido")
	ErrKIDDesconocido = errors.New("auth: kid desconocido")
	ErrFirma          = errors.New("auth: firma inválida")
	ErrVencido        = errors.New("auth: token vencido")
	ErrNoVigente      = errors.New("auth: token aún no vigente")
	ErrIssuer         = errors.New("auth: iss incorrecto")
	ErrAudiencia      = errors.New("auth: aud incorrecto")
	ErrTenant         = errors.New("auth: claim tenant inválido")
	// ErrServicio: token de cuenta de servicio mal formado (azp svc-* sin
	// client_id = azp, o client_id de un cliente que no es svc-*).
	ErrServicio = errors.New("auth: token de servicio inválido")
	// ErrJWKS: no hay claves cargadas (el IdP no respondió nunca). No es
	// culpa del cliente: HTTP 503 / gRPC Unavailable.
	ErrJWKS = errors.New("auth: JWKS no disponible")

	// Errores de autorización (403 / PermissionDenied), salvo
	// ErrSinPrincipal (401 / Unauthenticated).
	ErrSinPrincipal = errors.New("auth: petición sin principal (falta el middleware de auth)")
	ErrSinEmpresa   = errors.New("auth: el principal no tiene empresa")
	ErrPermiso      = errors.New("auth: permiso insuficiente")
	ErrNoServicio   = errors.New("auth: solo una cuenta de servicio puede indicar el tenant")
)

var motivos = []struct {
	err    error
	motivo string
}{
	{ErrSinToken, "sin_token"},
	{ErrMalFormado, "mal_formado"},
	{ErrAlgoritmo, "algoritmo"},
	{ErrKIDDesconocido, "kid_desconocido"},
	{ErrFirma, "firma"},
	{ErrVencido, "vencido"},
	{ErrNoVigente, "no_vigente"},
	{ErrIssuer, "issuer"},
	{ErrAudiencia, "audiencia"},
	{ErrTenant, "tenant"},
	{ErrServicio, "servicio"},
	{ErrJWKS, "jwks"},
	{ErrSinPrincipal, "sin_principal"},
	{ErrSinEmpresa, "sin_empresa"},
	{ErrPermiso, "permiso"},
	{ErrNoServicio, "no_servicio"},
}

// Motivo devuelve una etiqueta estable para métricas (authz_verify_total
// {motivo}): "ok" si err es nil, "otro" si no es un error de este paquete.
func Motivo(err error) string {
	if err == nil {
		return "ok"
	}
	for _, m := range motivos {
		if errors.Is(err, m.err) {
			return m.motivo
		}
	}
	return "otro"
}

func errorf(base error, formato string, args ...any) error {
	return fmt.Errorf("%w: "+formato, append([]any{base}, args...)...)
}
