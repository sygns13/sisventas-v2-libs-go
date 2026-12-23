package sesion

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
	authtk "github.com/sygns13/sisventas-v2-libs-go/auth/testkit"
)

// kcDispositivo: endpoints RFC 8628 mínimos. El token sale después de
// "pendientes" respuestas authorization_pending.
type kcDispositivo struct {
	token      string
	pendientes int32
	denegar    bool
	sondeos    atomic.Int32
	cliente    atomic.Value
}

func (k *kcDispositivo) servidor(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/realms/sisventas/protocol/openid-connect/auth/device":
			k.cliente.Store(r.PostForm.Get("client_id"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code": "dc-1", "user_code": "ABCD-EFGH", "expires_in": 600, "interval": 1,
				"verification_uri":          "https://auth.sisventas.localhost/realms/sisventas/device",
				"verification_uri_complete": "https://auth.sisventas.localhost/realms/sisventas/device?user_code=ABCD-EFGH",
			})
		case "/realms/sisventas/protocol/openid-connect/token":
			if r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" || r.PostForm.Get("device_code") != "dc-1" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			n := k.sondeos.Add(1)
			switch {
			case k.denegar:
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"access_denied"}`))
			case n <= k.pendientes:
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": k.token, "token_type": "Bearer", "expires_in": 300})
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func verificador(t *testing.T, idp *authtk.IdP) auth.Verifier {
	t.Helper()
	v, err := auth.NewVerifier(t.Context(), idp.Config())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func plataformaOrgctl(idp *authtk.IdP) authtk.Claims {
	return idp.Plataforma().Con("azp", ClienteOrgctl)
}

func TestAutenticar_PlatformAdmin(t *testing.T) {
	idp := authtk.NuevoIdP(t)
	k := &kcDispositivo{token: idp.Firmar(plataformaOrgctl(idp).Con("sub", "plat-1")), pendientes: 1}
	srv := k.servidor(t)
	d := NuevoDispositivo(Config{}, srv.URL, "sisventas", verificador(t, idp))
	var out bytes.Buffer
	p, err := d.Autenticar(t.Context(), &out)
	if err != nil {
		t.Fatal(err)
	}
	if p.Sub != "plat-1" || !p.Tiene(auth.RolPlataforma) {
		t.Fatalf("principal = %+v", p)
	}
	if k.cliente.Load() != ClienteOrgctl || k.sondeos.Load() != 2 {
		t.Fatalf("cliente %v, sondeos %d", k.cliente.Load(), k.sondeos.Load())
	}
	for _, s := range []string{"device?user_code=ABCD-EFGH", "ABCD-EFGH", "platform-admin"} {
		if !strings.Contains(out.String(), s) {
			t.Fatalf("salida sin %q:\n%s", s, out.String())
		}
	}
}

func TestAutenticar_Rechazos(t *testing.T) {
	idp := authtk.NuevoIdP(t)
	casos := map[string]struct {
		token string
		err   error
	}{
		"usuario de empresa":         {idp.Firmar(idp.Usuario(uuid.New(), "empresa-owner").Con("azp", ClienteOrgctl)), ErrNoPlataforma},
		"usuario sin empresa ni rol": {idp.Firmar(idp.Plataforma().Con("azp", ClienteOrgctl).Con("roles", []string{})), auth.ErrTenant},
		"platform-admin de la SPA":   {idp.Firmar(idp.Plataforma()), ErrNoPlataforma},
		"cuenta de servicio":         {idp.Firmar(idp.Servicio("svc-organizacion")), ErrNoPlataforma},
		"firma no publicada":         {idp.FirmarNoPublicada(plataformaOrgctl(idp)), auth.ErrKIDDesconocido},
		"vencido":                    {idp.Firmar(plataformaOrgctl(idp).Vence(time.Now().Add(-time.Hour))), auth.ErrVencido},
	}
	for nombre, c := range casos {
		t.Run(nombre, func(t *testing.T) {
			srv := (&kcDispositivo{token: c.token}).servidor(t)
			_, err := NuevoDispositivo(Config{}, srv.URL, "sisventas", verificador(t, idp)).Autenticar(t.Context(), &bytes.Buffer{})
			if !errors.Is(err, c.err) {
				t.Fatalf("err = %v; quiero %v", err, c.err)
			}
		})
	}
}

func TestAutenticar_Denegado(t *testing.T) {
	idp := authtk.NuevoIdP(t)
	srv := (&kcDispositivo{denegar: true}).servidor(t)
	_, err := NuevoDispositivo(Config{}, srv.URL, "sisventas", verificador(t, idp)).Autenticar(t.Context(), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("err = %v", err)
	}
}

func TestAutenticar_Espera(t *testing.T) {
	idp := authtk.NuevoIdP(t)
	srv := (&kcDispositivo{pendientes: 1 << 20}).servidor(t)
	inicio := time.Now()
	_, err := NuevoDispositivo(Config{Espera: 1500 * time.Millisecond}, srv.URL, "sisventas", verificador(t, idp)).
		Autenticar(t.Context(), &bytes.Buffer{})
	if err == nil || time.Since(inicio) > 10*time.Second {
		t.Fatalf("err = %v tras %s", err, time.Since(inicio))
	}
}

func TestAutenticar_SinIdP(t *testing.T) {
	idp := authtk.NuevoIdP(t)
	_, err := NuevoDispositivo(Config{}, "http://127.0.0.1:1", "sisventas", verificador(t, idp)).Autenticar(t.Context(), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "pedir código") {
		t.Fatalf("err = %v", err)
	}
}

func TestDesdeEntorno(t *testing.T) {
	idp := authtk.NuevoIdP(t)
	srv := (&kcDispositivo{token: idp.Firmar(plataformaOrgctl(idp).Con("sub", "plat-1"))}).servidor(t)
	cfg := idp.Config()
	t.Setenv("SV_IDP_ISSUER", cfg.Issuer)
	t.Setenv("SV_IDP_AUDIENCE", cfg.Audience)
	t.Setenv("SV_KC_URL", srv.URL)
	p, err := DesdeEntorno(t.Context(), &bytes.Buffer{})
	if err != nil || p.Sub != "plat-1" {
		t.Fatalf("principal %+v, err %v", p, err)
	}

	t.Setenv("SV_KC_URL", "")
	if _, err := DesdeEntorno(t.Context(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "SV_KC_URL") {
		t.Fatalf("sin SV_KC_URL: err = %v", err)
	}
}
