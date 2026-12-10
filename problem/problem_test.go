package problem

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sygns13/sisventas-v2-libs-go/obs"
)

func TestMarshal_ValoresPorDefecto(t *testing.T) {
	b, _ := json.Marshal(NotFound("No existe la marca."))
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if m["type"] != "about:blank" || m["title"] != "Not Found" || m["status"] != float64(404) ||
		m["detail"] != "No existe la marca." {
		t.Fatalf("json: %s", b)
	}
	if _, ok := m["instance"]; ok {
		t.Fatalf("instance vacío no debe salir: %s", b)
	}
}

func TestMarshal_ExtensionesNoPisanReservados(t *testing.T) {
	p := Validation("Datos inválidos.", map[string]string{"nombre": "obligatorio"}).With("status", 1)
	b, _ := json.Marshal(p)
	var back Problem
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.Status != 422 || back.Extensions["errors"].(map[string]any)["nombre"] != "obligatorio" {
		t.Fatalf("ida y vuelta: %+v", back)
	}
	if p.Extensions["status"] != 1 || back.Extensions["status"] != nil {
		t.Fatalf("reservado filtrado mal: %+v", back.Extensions)
	}
}

func TestWith_NoMutaOriginal(t *testing.T) {
	a := Conflict("x")
	_ = a.With("k", 1)
	if a.Extensions != nil {
		t.Fatal("With mutó el original")
	}
}

func TestWrite_ProblemEnvuelto(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/x/1", nil)
	r = r.WithContext(obs.WithRequestID(r.Context(), "rid"))
	w := httptest.NewRecorder()
	Write(w, r, fmt.Errorf("capa: %w", Forbidden("Sin permiso.")))

	if w.Code != 403 || w.Header().Get("Content-Type") != ContentType {
		t.Fatalf("code=%d ct=%s", w.Code, w.Header().Get("Content-Type"))
	}
	var p Problem
	_ = json.Unmarshal(w.Body.Bytes(), &p)
	if p.Instance != "/api/x/1" || p.Extensions["request_id"] != "rid" || p.Detail != "Sin permiso." {
		t.Fatalf("problema: %+v", p)
	}
}

func TestWrite_ErrorGenericoNoFiltraDetalle(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	Write(w, r, errors.New("dial tcp 10.0.0.5:5432: password=secreta"))
	if w.Code != 500 || strings.Contains(w.Body.String(), "10.0.0.5") || strings.Contains(w.Body.String(), "secreta") {
		t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
	}
	cause := errors.New("x")
	if p := From(cause); p.Status != 500 || !errors.Is(p, cause) {
		t.Fatalf("From: %+v", p)
	}
}

// P-PLT-08: Write registra los 500; Render escribe lo mismo sin registrar.
func TestRender_NoRegistra(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	ww, wr := httptest.NewRecorder(), httptest.NewRecorder()
	Write(ww, r, Internal(errors.New("causa")))
	if n := strings.Count(buf.String(), "error de servidor"); n != 1 {
		t.Fatalf("Write registró %d veces", n)
	}
	buf.Reset()
	Render(wr, r, Internal(errors.New("causa")))
	if buf.Len() != 0 {
		t.Fatalf("Render registró: %s", buf.String())
	}
	if wr.Code != 500 || wr.Body.String() != ww.Body.String() || wr.Header().Get("Content-Type") != ContentType {
		t.Fatalf("Render difiere de Write: %d %s", wr.Code, wr.Body.String())
	}
}

func TestLogValue_IncluyeCausa(t *testing.T) {
	v := Internal(errors.New("conexión rechazada")).LogValue().String()
	if !strings.Contains(v, "conexión rechazada") || strings.Contains(v, "{") {
		t.Fatalf("LogValue = %q", v)
	}
}
