package eventos_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sygns13/sisventas-v2-libs-go/datos"
	"github.com/sygns13/sisventas-v2-libs-go/eventos"
	"github.com/sygns13/sisventas-v2-libs-go/testkit"
)

func TestSubjectNATS(t *testing.T) {
	for tipo, want := range map[string]string{
		"pe.sisventas.ventas.VentaConfirmada.v1":         "sv.ventas.venta_confirmada.v1",
		"pe.sisventas.ping.PingRegistrado.v1":            "sv.ping.ping_registrado.v1",
		"pe.sisventas.facturacion.GREEmitida.v2":         "sv.facturacion.gre_emitida.v2",
		"pe.sisventas.inventario.StockActualizado.v10":   "sv.inventario.stock_actualizado.v10",
		"pe.sisventas.organizacion.EmpresaRegistrada.v1": "sv.organizacion.empresa_registrada.v1",
	} {
		got, err := eventos.SubjectNATS(tipo)
		if err != nil || got != want {
			t.Errorf("%s → %q (err %v), se esperaba %q", tipo, got, err, want)
		}
	}
	for _, tipo := range []string{"", "pe.sisventas.ventas.ventaConfirmada.v1", "pe.sisventas.Ventas.X.v1",
		"pe.sisventas.ventas.X.v0", "pe.otro.ventas.X.v1", "pe.sisventas.ventas.X"} {
		if _, err := eventos.SubjectNATS(tipo); !errors.Is(err, eventos.ErrSobreInvalido) {
			t.Errorf("%q: err = %v", tipo, err)
		}
	}
}

func eventoValido(t *testing.T) eventos.Event {
	t.Helper()
	e, err := eventos.Nuevo("pe.sisventas.ping.PingRegistrado.v1", uuid.Must(uuid.NewV7()), 1,
		map[string]any{"mensaje": "hola"})
	if err != nil {
		t.Fatal(err)
	}
	e.ID = uuid.Must(uuid.NewV7())
	e.Source = "/sisventas/ping"
	e.Time = time.Date(2026, 12, 9, 15, 4, 5, 123e6, time.FixedZone("PET", -5*3600))
	e.TenantID = testkit.TenantA
	e.CorrelationID = e.ID
	e.TraceParent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	return e
}

// El sobre cumple contratos/eventos/_comun/sobre.v1.schema.json.
func TestSobre_Contrato(t *testing.T) {
	e := eventoValido(t)
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"specversion", "id", "source", "type", "subject", "time", "datacontenttype",
		"tenantid", "correlationid", "traceparent", "aggregateversion", "data"} {
		if _, ok := m[k]; !ok {
			t.Errorf("falta %q en %s", k, b)
		}
	}
	if _, ok := m["causationid"]; ok {
		t.Error("causationid vacío no debe serializarse")
	}
	if m["specversion"] != "1.0" || m["datacontenttype"] != "application/json" || m["time"] != "2026-12-09T20:04:05.123Z" {
		t.Errorf("sobre: %s", b)
	}

	var e2 eventos.Event
	if err := json.Unmarshal(b, &e2); err != nil {
		t.Fatal(err)
	}
	if e2.ID != e.ID || e2.TenantID != e.TenantID || !e2.Time.Equal(e.Time) || e2.AggregateVersion != 1 {
		t.Fatalf("ida y vuelta: %+v", e2)
	}
	var data struct{ Mensaje string }
	if err := e2.Decode(&data); err != nil || data.Mensaje != "hola" {
		t.Fatalf("data: %+v (err %v)", data, err)
	}
}

func TestSobre_Invalido(t *testing.T) {
	casos := map[string]func(m map[string]any){
		"sin tenantid":        func(m map[string]any) { delete(m, "tenantid") },
		"specversion":         func(m map[string]any) { m["specversion"] = "0.3" },
		"id no v7":            func(m map[string]any) { m["id"] = uuid.NewString() },
		"type":                func(m map[string]any) { m["type"] = "VentaConfirmada" },
		"source":              func(m map[string]any) { m["source"] = "ventas" },
		"data no objeto":      func(m map[string]any) { m["data"] = []int{1} },
		"aggregateversion 0":  func(m map[string]any) { m["aggregateversion"] = 0 },
		"traceparent":         func(m map[string]any) { m["traceparent"] = "x" },
		"datacontenttype xml": func(m map[string]any) { m["datacontenttype"] = "application/xml" },
	}
	for nombre, mutar := range casos {
		t.Run(nombre, func(t *testing.T) {
			b, _ := json.Marshal(eventoValido(t))
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			mutar(m)
			b, _ = json.Marshal(m)
			var e eventos.Event
			if err := json.Unmarshal(b, &e); !errors.Is(err, eventos.ErrSobreInvalido) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	var e eventos.Event
	if err := json.Unmarshal([]byte("no es json"), &e); err == nil {
		t.Fatal("JSON inválido aceptado")
	}
}

func TestPermanente(t *testing.T) {
	base := errors.New("dato imposible")
	err := fmt.Errorf("envuelto: %w", eventos.Permanente(base))
	if !errors.Is(err, base) {
		t.Fatal("Permanente debe conservar la causa")
	}
	if eventos.Permanente(nil) != nil {
		t.Fatal("Permanente(nil) debe ser nil")
	}
}

func TestEnqueue_SinTenant(t *testing.T) {
	e := eventoValido(t)
	// Falla antes de usar la transacción.
	if err := eventos.Enqueue(context.Background(), nil, e); !errors.Is(err, datos.ErrSinTenant) {
		t.Fatalf("err = %v", err)
	}
}

// Sin NATS, Connect no falla (reintenta en segundo plano) y Check lo refleja.
func TestConnect_SinServidor(t *testing.T) {
	nc, js, err := eventos.Connect("prueba", eventos.Config{URL: "nats://127.0.0.1:1"})
	if err != nil || js == nil {
		t.Fatalf("Connect: %v", err)
	}
	defer nc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := eventos.Check(nc).Fn(ctx); err == nil {
		t.Fatal("Check sin servidor debe fallar")
	}
}
