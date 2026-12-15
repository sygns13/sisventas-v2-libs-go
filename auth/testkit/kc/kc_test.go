package kc_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sygns13/sisventas-v2-libs-go/auth/testkit/kc"
)

// Vectores de RFC 6238 (apéndice B, SHA1), últimos 6 dígitos.
func TestTOTP_RFC6238(t *testing.T) {
	for _, c := range []struct {
		seg  int64
		want string
	}{{59, "287082"}, {1111111109, "081804"}, {1234567890, "005924"}, {20000000000, "353130"}} {
		if got := kc.TOTP("12345678901234567890", time.Unix(c.seg, 0)); got != c.want {
			t.Errorf("TOTP(%d) = %s, se esperaba %s", c.seg, got, c.want)
		}
	}
}

func TestNuevo_AdminAPI(t *testing.T) {
	t.Setenv("SV_IDP_ADMIN_USER", "admin")
	t.Setenv("SV_IDP_ADMIN_PASSWORD", "x")
	mux := http.NewServeMux()
	mux.HandleFunc("POST /realms/master/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_id") != "admin-cli" || r.FormValue("username") != "admin" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok-admin"})
	})
	mux.HandleFunc("GET /admin/realms/sisventas/users", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-admin" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]string{{"id": "u1"}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	k := kc.Nuevo(t, srv.URL+"/realms/sisventas", srv.Client())
	if k.Realm != "sisventas" || k.Base != srv.URL {
		t.Fatalf("realm=%q base=%q", k.Realm, k.Base)
	}
	var us []struct {
		ID string `json:"id"`
	}
	if c := k.Admin(t, http.MethodGet, "/users", nil, &us); c != http.StatusOK || len(us) != 1 || us[0].ID != "u1" {
		t.Fatalf("admin: %d %v", c, us)
	}
}

func TestAleatorio(t *testing.T) {
	if a, b := kc.Aleatorio(16), kc.Aleatorio(16); a == b || len(a) != 22 {
		t.Fatalf("aleatorio: %q %q", a, b)
	}
}
