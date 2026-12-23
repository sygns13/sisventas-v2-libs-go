package kc_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/sygns13/sisventas-v2-libs-go/auth/testkit/kc"
)

// TestMain: con KC_COMANDO el binario de pruebas hace de comando de operador.
func TestMain(m *testing.M) {
	if u := os.Getenv("KC_COMANDO"); u != "" {
		_, _ = io.WriteString(os.Stdout, "Inicie sesión:\n  "+u+"\n  (o abra "+u+")\nEsperando\n")
		_, _ = io.WriteString(os.Stderr, "tenant inexistente\n")
		os.Exit(3)
	}
	os.Exit(m.Run())
}

// idpDispositivo: los formularios de KC para el device grant (email →
// contraseña → configurar TOTP → aceptar → página final).
func idpDispositivo(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	pasos := []string{}
	pagina := func(accion, campos string) string {
		return `<form id="f" action="` + accion + `?a=1&amp;b=2" method="post">` + campos + `</form>`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /realms/master/protocol/openid-connect/token", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok-admin"}`))
	})
	mux.HandleFunc("GET /realms/sisventas/device", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, pagina("/email", `<input name="username">`))
	})
	paso := func(ruta, campo, sigue string) {
		mux.HandleFunc("POST "+ruta, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("b") != "2" {
				t.Errorf("%s: action sin desescapar: %s", ruta, r.URL.RawQuery)
			}
			pasos = append(pasos, campo+"="+r.PostFormValue(campo))
			_, _ = io.WriteString(w, sigue)
		})
	}
	paso("/email", "username", pagina("/clave", `<input name="password">`))
	paso("/clave", "password", pagina("/totp", `<input type="hidden" name="totpSecret" value="a&amp;b">`))
	paso("/totp", "totpSecret", pagina("/aceptar", `<button name="accept">`))
	paso("/aceptar", "accept", "Dispositivo conectado")
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &pasos
}

func TestDispositivo(t *testing.T) {
	t.Setenv("SV_IDP_ADMIN_USER", "admin")
	t.Setenv("SV_IDP_ADMIN_PASSWORD", "x")
	srv, pasos := idpDispositivo(t)
	k := kc.Nuevo(t, srv.URL+"/realms/sisventas", srv.Client())
	yo, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KC_COMANDO", srv.URL+"/realms/sisventas/device?user_code=AB-CD")
	var secreto string
	codigo, salida := kc.EjecutarConDispositivo(t, k.AprobarDispositivo(t, kc.Plataforma, "clave", &secreto), yo)
	if codigo != 3 || !strings.Contains(salida, "Esperando") || !strings.Contains(salida, "tenant inexistente") {
		t.Fatalf("código %d, salida:\n%s", codigo, salida)
	}
	quiero := "username=" + kc.Plataforma + " password=clave totpSecret=a&b accept=Yes"
	if got := strings.Join(*pasos, " "); got != quiero || secreto != "a&b" {
		t.Fatalf("pasos %q, secreto %q; quiero %q", got, secreto, quiero)
	}
}
