package kc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// reDispositivo: URL de verificación del device grant (auth/sesion).
var reDispositivo = regexp.MustCompile(`https?://\S+/device\?user_code=\S+`)

// AprobarDispositivo devuelve la aprobación del device grant (auth/sesion)
// como la haría el operador: abre la URL de verificación en un navegador sin
// cookies, inicia sesión con email y pass (TOTP: lo configura si hace falta y
// lo deja en *secreto; si ya lo tiene, usa *secreto) y acepta. KC no admite
// el mismo código TOTP dos veces: entre dos aprobaciones, EsperarOtroTOTP.
func (k *Keycloak) AprobarDispositivo(t testing.TB, email, pass string, secreto *string) func(string) error {
	return func(inicio string) error {
		s := k.NuevaSesion(t)
		base, err := url.Parse(inicio)
		if err != nil {
			return err
		}
		abs := func(ref string) (string, error) {
			u, err := base.Parse(ref)
			if err != nil {
				return "", err
			}
			return u.String(), nil
		}
		est, body, loc, err := s.pedir(http.MethodGet, inicio, nil)
		for range 15 {
			if err != nil {
				return err
			}
			var form url.Values
			switch {
			case est == http.StatusFound || est == http.StatusSeeOther:
				u, err2 := abs(loc)
				if err2 != nil {
					return err2
				}
				est, body, loc, err = s.pedir(http.MethodGet, u, nil)
				continue
			case est != http.StatusOK:
				return fmt.Errorf("aprobar el dispositivo: estado %d", est)
			case reTOTP.MatchString(body):
				m := reValor.FindStringSubmatch(reTOTP.FindString(body))
				if m == nil {
					return errors.New("totpSecret sin valor")
				}
				*secreto = html.UnescapeString(m[1])
				form = url.Values{"totp": {TOTP(*secreto, time.Now())}, "totpSecret": {*secreto}, "userLabel": {"prueba"}, "mode": {"manual"}}
			case strings.Contains(body, `id="otp"`):
				form = url.Values{"otp": {TOTP(*secreto, time.Now())}}
			case strings.Contains(body, `name="password"`):
				form = url.Values{"password": {pass}, "credentialId": {""}}
				if strings.Contains(body, `name="username"`) {
					form.Set("username", email)
				}
			case strings.Contains(body, `name="username"`):
				form = url.Values{"username": {email}}
			case strings.Contains(body, `name="accept"`):
				form = url.Values{"accept": {"Yes"}}
			default:
				return nil // página final del dispositivo
			}
			a := accion(body)
			if a == "" {
				return fmt.Errorf("aprobar el dispositivo: formulario sin action (%d)", est)
			}
			u, err2 := abs(a)
			if err2 != nil {
				return err2
			}
			est, body, loc, err = s.pedir(http.MethodPost, u, form)
		}
		return errors.New("aprobar el dispositivo: demasiados pasos")
	}
}

// EsperarOtroTOTP duerme hasta la siguiente ventana TOTP de 30 s.
func EsperarOtroTOTP() {
	time.Sleep(time.Until(time.Now().Truncate(30 * time.Second).Add(31 * time.Second)))
}

// EjecutarConDispositivo corre un comando de operador (p. ej. docker exec …)
// y llama a aprobar con la URL del device grant cuando aparece en su salida.
// Devuelve el código de salida y stdout seguido de stderr.
func EjecutarConDispositivo(t testing.TB, aprobar func(string) error, comando string, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, comando, args...) //nolint:gosec // G204: comando fijo de la prueba
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var errOut, salida strings.Builder
	cmd.Stderr = &errOut
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Si aprobar falla se corta el comando: si no, esperaría la autorización
	// hasta que venza.
	aprobado := make(chan error, 1)
	pedido := false
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		linea := sc.Text()
		salida.WriteString(linea + "\n")
		if u := reDispositivo.FindString(linea); u != "" && !pedido {
			pedido = true
			go func() {
				err := aprobar(u)
				if err != nil {
					cancel()
				}
				aprobado <- err
			}()
		}
	}
	_, _ = io.Copy(io.Discard, out)
	err = cmd.Wait()
	if pedido {
		if e := <-aprobado; e != nil {
			t.Fatalf("aprobar el dispositivo: %v\n%s%s", e, salida.String(), errOut.String())
		}
	}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return ee.ExitCode(), salida.String() + errOut.String()
	case err != nil:
		t.Fatalf("%s: %v\n%s", comando, err, errOut.String())
	}
	return 0, salida.String() + errOut.String()
}
