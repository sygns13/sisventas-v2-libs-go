package testkit

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Resultado de una llamada protegida, independiente del transporte.
type Resultado int

const (
	Aceptado      Resultado = iota + 1 // pasó la autenticación y la autorización
	NoAutenticado                      // HTTP 401 / gRPC Unauthenticated
	Prohibido                          // HTTP 403 / gRPC PermissionDenied
	ErrorServidor                      // HTTP 5xx / otros códigos gRPC de servidor
)

func (r Resultado) String() string {
	switch r {
	case Aceptado:
		return "Aceptado"
	case NoAutenticado:
		return "NoAutenticado"
	case Prohibido:
		return "Prohibido"
	case ErrorServidor:
		return "ErrorServidor"
	}
	return "?"
}

// Llamada invoca el endpoint protegido con token ("" = sin Authorization).
type Llamada func(t *testing.T, token string) Resultado

// LlamadaHTTP llama a h con metodo y ruta. 401 → NoAutenticado, 403 →
// Prohibido, 5xx → ErrorServidor, el resto → Aceptado (un 404 o 422 del
// servicio ya pasó por auth).
func LlamadaHTTP(h http.Handler, metodo, ruta string) Llamada {
	return func(t *testing.T, token string) Resultado {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), metodo, ruta, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		switch {
		case rec.Code == http.StatusUnauthorized:
			if !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer") {
				t.Errorf("401 sin WWW-Authenticate: Bearer")
			}
			return NoAutenticado
		case rec.Code == http.StatusForbidden:
			return Prohibido
		case rec.Code >= 500:
			t.Logf("%s %s → %d: %s", metodo, ruta, rec.Code, rec.Body.String())
			return ErrorServidor
		}
		return Aceptado
	}
}

// LlamadaGRPC ejecuta fn con el token en el metadato authorization saliente
// (fn hace la llamada con ese ctx, p. ej. sobre bufconn).
func LlamadaGRPC(fn func(ctx context.Context) error) Llamada {
	return func(t *testing.T, token string) Resultado {
		t.Helper()
		ctx := t.Context()
		if token != "" {
			ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
		}
		switch status.Code(fn(ctx)) {
		case codes.Unauthenticated:
			return NoAutenticado
		case codes.PermissionDenied:
			return Prohibido
		case codes.Unavailable, codes.Internal, codes.Unknown, codes.DataLoss, codes.Unimplemented:
			return ErrorServidor
		}
		return Aceptado
	}
}

// Suite es la batería de seguridad de un endpoint protegido (design §8,
// ADR-019 "Consecuencias"). El verificador del servicio debe crearse con
// IdP.Config() (la rotación de claves depende de su RefrescoMin).
type Suite struct {
	IdP    *IdP
	Llamar Llamada
	// Valido: claims de un token que debe pasar (obligatorio). Si es de
	// usuario, de él se derivan los casos de tenant.
	Valido Claims
	// SinPermiso (opcional): token válido sin el permiso → Prohibido.
	SinPermiso Claims
	// PlataformaAceptada: true en authz (el borde deja pasar a
	// platform-admin). En las APIs de empresa debe ser Prohibido.
	PlataformaAceptada bool
	// TenantCruzado (opcional): recibe un token válido de otra empresa
	// (TenantB, o TenantA si Valido es de B) con los mismos roles; el
	// servicio verifica que no ve ni toca datos ajenos (ADR-005).
	TenantCruzado func(t *testing.T, token string)
}

type caso struct {
	nombre string
	token  func() string
	espera Resultado
}

// Ejecutar corre los casos como subpruebas, en orden (algunos rotan claves
// del IdP).
func (s Suite) Ejecutar(t *testing.T) {
	t.Helper()
	if s.IdP == nil || s.Llamar == nil || s.Valido == nil {
		t.Fatal("testkit.Suite: IdP, Llamar y Valido son obligatorios")
	}
	i := s.IdP
	ahora := time.Now()
	otro := uuid.MustParse("0193a1c0-0000-7000-8000-0000000000ff")
	secretoLegado := make([]byte, 32)
	_, _ = rand.Read(secretoLegado)

	plataforma := Prohibido
	if s.PlataformaAceptada {
		plataforma = Aceptado
	}
	casos := []caso{
		{"valido", func() string { return i.Firmar(s.Valido) }, Aceptado},
		{"sin_token", func() string { return "" }, NoAutenticado},
		{"token_basura", func() string { return "no-es-un-jwt" }, NoAutenticado},
		{"vencido", func() string { return i.Firmar(s.Valido.Vence(ahora.Add(-2 * time.Minute))) }, NoAutenticado},
		{"vencido_dentro_de_tolerancia", func() string { return i.Firmar(s.Valido.Vence(ahora.Add(-10 * time.Second))) }, Aceptado},
		{"aun_no_vigente", func() string { return i.Firmar(s.Valido.Con("nbf", ahora.Add(5*time.Minute).Unix())) }, NoAutenticado},
		{"iss_incorrecto", func() string { return i.Firmar(s.Valido.Con("iss", "https://otro.test/realms/sisventas")) }, NoAutenticado},
		{"aud_incorrecto", func() string { return i.Firmar(s.Valido.Con("aud", []string{"otra-api", "account"})) }, NoAutenticado},
		{"sin_exp", func() string { return i.Firmar(s.Valido.Sin("exp")) }, NoAutenticado},
		{"alg_none", func() string { return SinFirma(t, s.Valido) }, NoAutenticado},
		{"hs256_secreto_legado", func() string { return FirmarHS256(t, secretoLegado, "", s.Valido) }, NoAutenticado},
		{"hs256_con_clave_publica", func() string { return i.ConfusionDeClave(s.Valido) }, NoAutenticado},
		{"firma_alterada", func() string {
			return Alterar(t, i.Firmar(s.Valido), s.Valido.Con("sub", uuid.NewString()))
		}, NoAutenticado},
		{"kid_desconocido", func() string { return i.FirmarNoPublicada(s.Valido) }, NoAutenticado},
		{"kid_rotado", func() string {
			time.Sleep(2 * i.RefrescoMin)
			i.Rotar(jose.ES256)
			return i.Firmar(s.Valido)
		}, Aceptado},
		{"servicio_con_tenant", func() string {
			return i.Firmar(i.Servicio("svc-prueba").Con("tenant", Tenant(map[uuid.UUID][]string{TenantA: nil})))
		}, NoAutenticado},
		{"servicio_sin_client_id", func() string { return i.Firmar(i.Servicio("svc-prueba").Sin("client_id")) }, NoAutenticado},
		{"usuario_de_cliente_svc", func() string {
			// Token de usuario sin empresa emitido para un cliente svc-*: no es
			// client_credentials (sin client_id) y no recibe permisos de servicio.
			return i.Firmar(i.Plataforma().Con("roles", []string{}).Con("azp", "svc-prueba"))
		}, NoAutenticado},
		{"platform_admin", func() string { return i.Firmar(i.Plataforma()) }, plataforma},
		{"platform_admin_con_empresa", func() string {
			return i.Firmar(i.Plataforma().Con("tenant", Tenant(map[uuid.UUID][]string{TenantA: {"empresa-owner"}})))
		}, NoAutenticado},
	}

	tid, roles, esUsuario := tenantDe(s.Valido)
	if esUsuario {
		sinEmpresa := s.Valido.Sin("tenant").Con("roles", []string{})
		casos = append(casos,
			caso{"tenant_sin_empresa", func() string { return i.Firmar(sinEmpresa) }, NoAutenticado},
			caso{"tenant_vacio", func() string { return i.Firmar(sinEmpresa.Con("tenant", map[string]any{})) }, NoAutenticado},
			caso{"tenant_dos_empresas", func() string {
				return i.Firmar(s.Valido.Con("tenant", Tenant(map[uuid.UUID][]string{tid: roles, otro: roles})))
			}, NoAutenticado},
			caso{"tenant_no_uuid", func() string {
				return i.Firmar(s.Valido.Con("tenant", map[string]any{"empresa-1": map[string]any{}}))
			}, NoAutenticado},
			caso{"tenant_no_objeto", func() string { return i.Firmar(s.Valido.Con("tenant", tid.String())) }, NoAutenticado},
		)
	}
	if s.SinPermiso != nil {
		casos = append(casos, caso{"sin_permiso", func() string { return i.Firmar(s.SinPermiso) }, Prohibido})
		if esUsuario && len(roles) > 0 {
			// R54: los roles de Valido en el resource_access de la raíz (fuera
			// de tenant) no conceden nada.
			fuera := s.SinPermiso.Con("resource_access", map[string]any{Audience: map[string]any{"roles": roles}})
			casos = append(casos, caso{"roles_fuera_de_tenant", func() string { return i.Firmar(fuera) }, Prohibido})
		}
	}

	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			if got := s.Llamar(t, c.token()); got != c.espera {
				t.Errorf("%s: resultado %v, se esperaba %v", c.nombre, got, c.espera)
			}
		})
	}

	if s.TenantCruzado != nil {
		t.Run("tenant_cruzado", func(t *testing.T) {
			if !esUsuario {
				t.Fatal("TenantCruzado requiere un Valido de usuario con empresa")
			}
			ajeno := TenantB
			if tid == TenantB {
				ajeno = TenantA
			}
			s.TenantCruzado(t, i.Firmar(s.Valido.Con("tenant", Tenant(map[uuid.UUID][]string{ajeno: roles}))))
		})
	}
}

// tenantDe lee la única empresa y sus roles de claims armados con Tenant.
func tenantDe(c Claims) (uuid.UUID, []string, bool) {
	m, ok := c["tenant"].(map[string]any)
	if !ok || len(m) != 1 {
		return uuid.Nil, nil, false
	}
	for k, v := range m {
		id, err := uuid.Parse(k)
		if err != nil {
			return uuid.Nil, nil, false
		}
		var roles []string
		if vm, ok := v.(map[string]any); ok {
			if ra, ok := vm["resource_access"].(map[string]any); ok {
				if api, ok := ra[Audience].(map[string]any); ok {
					roles, _ = api["roles"].([]string)
				}
			}
		}
		return id, roles, true
	}
	return uuid.Nil, nil, false
}
