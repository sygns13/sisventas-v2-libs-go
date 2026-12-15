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
// El login (PKCE S256 + paso Organization + TOTP) y la preparación de los
// usuarios están en auth/testkit/kc (también lo usan las e2e de los
// servicios). No se imprime ningún token ni secreto.

import (
	"encoding/base64"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
	"github.com/sygns13/sisventas-v2-libs-go/auth/testkit/kc"
)

// entornoKC: Keycloak del compose y el secreto de svc-facturacion.
func entornoKC(t *testing.T) (*kc.Keycloak, string) {
	t.Helper()
	if testing.Short() {
		t.Skip("integración con Keycloak: se omite con -short")
	}
	issuer := os.Getenv("SV_IDP_ISSUER")
	if issuer == "" {
		t.Skip("integración con Keycloak: falta SV_IDP_ISSUER (ver CLAUDE.md)")
	}
	secreto := os.Getenv("SV_IDP_CLIENT_FACTURACION_SECRET")
	if secreto == "" {
		t.Fatal("falta la variable SV_IDP_CLIENT_FACTURACION_SECRET")
	}
	return kc.Nuevo(t, issuer, nil), secreto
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
		Issuer: k.Issuer, Audience: "sisventas-api", Leeway: 30 * time.Second, Algs: []string{"RS256", "ES256"},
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
		tok, err := k.NuevaSesion(t).Login(kc.VendA, k.Preparar(t, kc.VendA))
		if err != nil {
			t.Fatal(err)
		}
		p := verificar(t, tok)
		if p.TenantID != kc.TenantA || !slices.Equal(p.Roles, []string{"vendedor"}) || p.Servicio ||
			p.Cliente != "sisventas-spa" || p.Email != kc.VendA || !slices.Equal(p.Permisos, []string{"catalogo:leer"}) {
			t.Fatalf("principal: tenant=%v roles=%v servicio=%v cliente=%s permisos=%v", p.TenantID, p.Roles, p.Servicio, p.Cliente, p.Permisos)
		}
		if err := auth.Autorizar(auth.NewContext(ctx, p), "ventas:anular"); !errors.Is(err, auth.ErrPermiso) {
			t.Fatalf("vendedor no anula: %v", err)
		}
		// Otro aud configurado → 401 (el token es de sisventas-api).
		otro, err := auth.NewVerifier(ctx, auth.Config{Issuer: k.Issuer, Audience: "otra-api", Algs: []string{"RS256"}})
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
		tok, err := k.NuevaSesion(t).Login(kc.AdminB, k.Preparar(t, kc.AdminB))
		if err != nil {
			t.Fatal(err)
		}
		p := verificar(t, tok)
		if p.TenantID != kc.TenantB || !slices.Equal(p.Roles, []string{"empresa-admin"}) {
			t.Fatalf("tenant=%v roles=%v", p.TenantID, p.Roles)
		}
		if err := auth.Autorizar(auth.NewContext(ctx, p), "ventas:anular"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("multiempresa_seleccion", func(t *testing.T) {
		s := k.NuevaSesion(t)
		tok, err := s.Login(kc.Multi, k.Preparar(t, kc.Multi))
		if err != nil {
			t.Fatal(err)
		}
		// Antes de elegir: tenant vacío → 401 (IDN-R1).
		if _, err := v.Verify(ctx, tok); !errors.Is(err, auth.ErrTenant) {
			t.Fatalf("sin elegir empresa: %v", err)
		}
		// organization:* da 0 o 2 claves (o el IdP lo rechaza): nunca una empresa.
		switch comodin, err := s.Reauth("openid organization:*"); {
		case err == nil:
			if _, err := v.Verify(ctx, comodin); !errors.Is(err, auth.ErrTenant) {
				t.Fatalf("organization:*: %v", err)
			}
		case errors.Is(err, kc.ErrOIDC):
			t.Logf("organization:* rechazado por el IdP (%v): tampoco da una empresa", err)
		default:
			t.Fatalf("organization:*: %v", err)
		}
		for _, c := range []struct {
			tid uuid.UUID
			rol string
		}{{kc.TenantB, "vendedor"}, {kc.TenantA, "empresa-admin"}} {
			tok, err := s.Reauth("openid organization:" + c.tid.String())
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
		tok, err := k.NuevaSesion(t).Login(kc.Plataforma, k.Preparar(t, kc.Plataforma))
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
			TokenURL: k.Issuer + "/protocol/openid-connect/token", ClientID: "svc-facturacion", ClientSecret: secretoFact,
		})
		if err != nil {
			t.Fatal(err)
		}
		kc.Pausa()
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
		sctx, err := auth.ConTenantDeServicio(auth.NewContext(ctx, p), kc.TenantA)
		if err != nil || sctx == nil {
			t.Fatalf("tenant explícito del servicio: %v", err)
		}
	})
}
