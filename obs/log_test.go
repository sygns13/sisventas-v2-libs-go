package obs

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

func TestLogger_CamposDeContextoYEnmascarado(t *testing.T) {
	var buf bytes.Buffer
	log := NewJSONLogger(&buf, slog.LevelInfo).With("api_key", "abc")

	tp := sdktrace.NewTracerProvider()
	ctx, span := tp.Tracer("t").Start(context.Background(), "op")
	defer span.End()
	ctx = WithTenantID(WithRequestID(ctx, "req-1"), "ten-1")

	log.InfoContext(ctx, "hola", "password", "x",
		slog.Group("http", slog.String("Authorization", "Bearer y"), slog.Int("status", 200)))

	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("log no es JSON: %v (%s)", err, buf.String())
	}
	if m["trace_id"] != span.SpanContext().TraceID().String() {
		t.Errorf("trace_id = %v", m["trace_id"])
	}
	if m["span_id"] == nil || m["request_id"] != "req-1" || m["tenant_id"] != "ten-1" {
		t.Errorf("campos de contexto: %v", m)
	}
	if m["password"] != Redactado || m["api_key"] != Redactado {
		t.Errorf("sin enmascarar: %v", m)
	}
	h := m["http"].(map[string]any)
	if h["Authorization"] != Redactado || h["status"] != float64(200) {
		t.Errorf("grupo: %v", h)
	}
}

func TestLogger_SinTraza(t *testing.T) {
	var buf bytes.Buffer
	NewJSONLogger(&buf, slog.LevelInfo).Info("x")
	var m map[string]any
	_ = json.Unmarshal(buf.Bytes(), &m)
	if _, ok := m["trace_id"]; ok {
		t.Errorf("trace_id sin span: %v", m)
	}
}

func TestSetupWith_SinEndpoint(t *testing.T) {
	shutdown, err := SetupWith(context.Background(), "prueba", Config{Env: "ci", LogLevel: "debug"})
	if err != nil {
		t.Fatal(err)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := SetupWith(context.Background(), "x", Config{LogLevel: "ruido"}); err == nil {
		t.Fatal("nivel inválido debía fallar")
	}
}

func TestEsSensible_DatosPersonales(t *testing.T) {
	for _, k := range []string{"email", "cliente_email", "Correo", "dni", "cliente_dni", "ruc", "proveedor.ruc",
		"numero_documento", "telefono", "celular", "direccion", "access_token", "Authorization"} {
		if !esSensible(k) {
			t.Errorf("%q debía enmascararse", k)
		}
	}
	for _, k := range []string{"estructura", "instruccion", "status", "route", "trace_id", "tenant_id", "producto_id"} {
		if esSensible(k) {
			t.Errorf("%q no debía enmascararse", k)
		}
	}
}

func TestSetupWith_ConEndpoint(t *testing.T) {
	// Los exportadores conectan de forma perezosa: no requiere collector.
	shutdown, err := SetupWith(context.Background(), "prueba",
		Config{OTelEndpoint: "http://127.0.0.1:1", Env: "ci", LogLevel: "info"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	inicio := time.Now()
	_ = shutdown(ctx) // sin collector el vaciado falla; debe volver al vencer el plazo
	if d := time.Since(inicio); d > 2*time.Second {
		t.Fatalf("shutdown tardó %s con plazo de 500ms", d)
	}
}
