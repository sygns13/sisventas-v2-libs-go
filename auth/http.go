package auth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/sygns13/sisventas-v2-libs-go/problem"
	"github.com/sygns13/sisventas-v2-libs-go/tenant"
)

// HeaderTenantID es la cabecera que agrega authz en el borde. Solo sirve
// para trazas: el tenant sale siempre del token (IDN-R2, H-IDN-03).
const HeaderTenantID = "X-Tenant-Id"

type ctxKey struct{}

// NewContext devuelve ctx con el principal y, si tiene empresa, con su
// tenant (tenant.With). Lo usa HTTPMiddleware; sirve también en pruebas de
// handlers.
func NewContext(ctx context.Context, p Principal) context.Context {
	ctx = context.WithValue(ctx, ctxKey{}, p)
	if p.TenantID != uuid.Nil {
		ctx = tenant.With(ctx, p.TenantID)
	}
	return ctx
}

// FromContext devuelve el principal de la petición.
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

// HTTPMiddleware exige un access token válido (Authorization: Bearer) y deja
// el Principal y el tenant en el contexto. Sin token o con token inválido
// responde 401 RFC 9457 con WWW-Authenticate (RFC 6750); si no hay JWKS,
// 503. Cuenta cada verificación en sv.auth.verificaciones.
func HTTPMiddleware(v Verifier) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			raw, err := ExtraerBearer(r.Header.Get("Authorization"))
			var p Principal
			if err == nil {
				p, err = v.Verify(ctx, raw)
			}
			registrarVerificacion(ctx, "http", err)
			if err != nil {
				slog.DebugContext(ctx, "token rechazado", slog.String("motivo", Motivo(err)), slog.Any("error", err))
				EscribirError(w, r, err)
				return
			}
			if h := r.Header.Get(HeaderTenantID); h != "" && !strings.EqualFold(h, p.TenantID.String()) {
				// H-IDN-03: se usa el del token y se registra el incidente.
				slog.WarnContext(ctx, "X-Tenant-Id distinto del tenant del token; se usa el del token",
					slog.String("x_tenant_id", recortar(h, 64)), slog.String("tenant_token", p.TenantID.String()),
					slog.String("sub", p.Sub))
			}
			next.ServeHTTP(w, r.WithContext(NewContext(ctx, p)))
		})
	}
}

// Require exige que el principal tenga todos los permisos (403 RFC 9457 si
// no). Un usuario sin empresa (platform-admin) también recibe 403: todas las
// APIs de esta entrega son de empresa (H-IDN-01). Va después de
// HTTPMiddleware.
func Require(perms ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := Autorizar(r.Context(), perms...); err != nil {
				EscribirError(w, r, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// Autorizar es Require para cualquier transporte: nil si el principal del
// contexto tiene todos los permisos. ErrSinPrincipal (→ 401) si no hay
// principal; ErrSinEmpresa o ErrPermiso (→ 403) si no alcanza.
func Autorizar(ctx context.Context, perms ...string) error {
	p, ok := FromContext(ctx)
	if !ok {
		return ErrSinPrincipal
	}
	if !p.Servicio && p.TenantID == uuid.Nil {
		return ErrSinEmpresa
	}
	for _, perm := range perms {
		if !p.Puede(perm) {
			return errorf(ErrPermiso, "falta %s", perm)
		}
	}
	return nil
}

// ConTenantDeServicio fija el tenant de una llamada de servicio a servicio,
// que viaja como parámetro explícito (design §6.3). Solo lo acepta si el
// principal es una cuenta de servicio: un usuario nunca elige su tenant
// (IDN-R2).
func ConTenantDeServicio(ctx context.Context, id uuid.UUID) (context.Context, error) {
	p, ok := FromContext(ctx)
	if !ok {
		return ctx, ErrSinPrincipal
	}
	if !p.Servicio {
		return ctx, ErrNoServicio
	}
	if id == uuid.Nil {
		return ctx, errorf(ErrTenant, "tenant vacío")
	}
	return tenant.With(ctx, id), nil
}

// EscribirError traduce un error de Verify o de Autorizar a una respuesta
// RFC 9457 con WWW-Authenticate (RFC 6750): 401 si el token falta o no
// sirve, 403 si no alcanza, 503 (Retry-After) sin JWKS. Lo usan
// HTTPMiddleware, Require y authz (misma respuesta en el borde y en los
// servicios).
func EscribirError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrJWKS):
		w.Header().Set("Retry-After", "30")
		problem.Write(w, r, problem.New(http.StatusServiceUnavailable, "No se pueden verificar tokens por ahora."))
	case errors.Is(err, ErrSinToken), errors.Is(err, ErrSinPrincipal):
		w.Header().Set("WWW-Authenticate", `Bearer realm="sisventas"`)
		problem.Write(w, r, problem.Unauthorized("Falta el token (Authorization: Bearer)."))
	case errors.Is(err, ErrVencido):
		w.Header().Set("WWW-Authenticate", `Bearer realm="sisventas", error="invalid_token", error_description="token vencido"`)
		problem.Write(w, r, problem.Unauthorized("El token venció."))
	case errors.Is(err, ErrSinEmpresa):
		w.Header().Set("WWW-Authenticate", `Bearer realm="sisventas", error="insufficient_scope"`)
		problem.Write(w, r, problem.Forbidden("Esta operación requiere una empresa activa."))
	case errors.Is(err, ErrPermiso), errors.Is(err, ErrNoServicio):
		w.Header().Set("WWW-Authenticate", `Bearer realm="sisventas", error="insufficient_scope"`)
		problem.Write(w, r, problem.Forbidden("No tiene permiso para esta operación."))
	default:
		w.Header().Set("WWW-Authenticate", `Bearer realm="sisventas", error="invalid_token"`)
		problem.Write(w, r, problem.Unauthorized("Token inválido."))
	}
}

func recortar(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
