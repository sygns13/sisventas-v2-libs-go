package eventos_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"go.opentelemetry.io/otel/attribute"

	"github.com/sygns13/sisventas-v2-libs-go/datos"
	"github.com/sygns13/sisventas-v2-libs-go/eventos"
	"github.com/sygns13/sisventas-v2-libs-go/tenant"
	"github.com/sygns13/sisventas-v2-libs-go/testkit"
)

func TestEspejoUI_Mensaje(t *testing.T) {
	venta, comprobante := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	firmado := eventos.Notificacion{Tipo: "firmado", ID: "ventaId", Entidad: "ComprobanteElectronico",
		Claves: map[string]string{"id": "comprobanteId"}}
	casos := []struct {
		nombre string
		n      eventos.Notificacion
		data   map[string]any
		cuerpo string // vacío: error
	}{
		{"el subject lleva un id que no es el agregado", firmado,
			map[string]any{"ventaId": venta, "comprobanteId": comprobante, "hash": "secreto"},
			`{"__typename":"ComprobanteElectronico","id":"` + comprobante.String() + `"}`},
		{"clave compuesta", eventos.Notificacion{Tipo: "firmado", ID: "ventaId", Entidad: "X",
			Claves: map[string]string{"a": "ventaId", "b": "comprobanteId"}},
			map[string]any{"ventaId": venta, "comprobanteId": comprobante},
			`{"__typename":"X","a":"` + venta.String() + `","b":"` + comprobante.String() + `"}`},
		{"falta el id", firmado, map[string]any{"comprobanteId": comprobante}, ""},
		{"falta la clave", firmado, map[string]any{"ventaId": venta}, ""},
		{"id nulo", firmado, map[string]any{"ventaId": nil, "comprobanteId": comprobante}, ""},
		{"comodín en el id", firmado, map[string]any{"ventaId": ">", "comprobanteId": comprobante}, ""},
		{"la clave no es un UUID", firmado, map[string]any{"ventaId": venta, "comprobanteId": "a@b.pe"}, ""},
		{"la clave es un número", firmado, map[string]any{"ventaId": venta, "comprobanteId": 7}, ""},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			e := eventoValido(t)
			e.Type = "pe.sisventas.facturacion.ComprobanteFirmado.v1"
			e.Data, _ = json.Marshal(c.data)
			sobre, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			subj, cuerpo, err := eventos.Mensaje(c.n, sobre)
			if c.cuerpo == "" {
				if err == nil {
					t.Fatalf("se esperaba error: %s %s", subj, cuerpo)
				}
				return
			}
			want := "ui." + testkit.TenantA.String() + ".facturacion.firmado." + venta.String()
			if err != nil || subj != want || string(cuerpo) != c.cuerpo {
				t.Errorf("%s %s (err %v), se esperaba %s %s", subj, cuerpo, err, want, c.cuerpo)
			}
		})
	}
}

func TestEspejoUI_Configuracion(t *testing.T) {
	const tipo = "pe.sisventas.ventas.VentaConfirmada.v1"
	buena := eventos.Notificacion{Tipo: "resultado", ID: "ventaId", Entidad: "ResultadoVenta",
		Claves: map[string]string{"id": "ventaId"}}
	if err := eventos.ValidarEspejo(eventos.EspejoUI{tipo: buena}); err != nil {
		t.Fatal(err)
	}
	if err := eventos.ValidarEspejo(eventos.EspejoUI{"VentaConfirmada": buena}); !errors.Is(err, eventos.ErrSobreInvalido) {
		t.Errorf("type inválido: %v", err)
	}
	for nombre, cambiar := range map[string]func(*eventos.Notificacion){
		"sin tipo":          func(n *eventos.Notificacion) { n.Tipo = "" },
		"tipo con punto":    func(n *eventos.Notificacion) { n.Tipo = "a.b" },
		"tipo comodín":      func(n *eventos.Notificacion) { n.Tipo = "*" },
		"sin id":            func(n *eventos.Notificacion) { n.ID = "" },
		"sin entidad":       func(n *eventos.Notificacion) { n.Entidad = "" },
		"sin claves":        func(n *eventos.Notificacion) { n.Claves = nil },
		"clave __typename":  func(n *eventos.Notificacion) { n.Claves = map[string]string{"__typename": "ventaId"} },
		"campo de la clave": func(n *eventos.Notificacion) { n.Claves = map[string]string{"id": ""} },
	} {
		n := buena
		cambiar(&n)
		if err := eventos.ValidarEspejo(eventos.EspejoUI{tipo: n}); err == nil {
			t.Errorf("%s: se esperaba error", nombre)
		}
	}
}

// espejo de los eventos de encolar.
func (e entorno) espejo() eventos.EspejoUI {
	return eventos.EspejoUI{e.tipo: {Tipo: "resultado", ID: "pruebaId", Entidad: "Prueba", Claves: map[string]string{"id": "pruebaId"}}}
}

// notificados junta lo que llega a ui.*.<contexto>.> → veces.
func (e entorno) notificados(t *testing.T, nc *nats.Conn) func() map[string]int {
	t.Helper()
	var mu sync.Mutex
	vistos := map[string]int{}
	sub, err := nc.Subscribe("ui.*."+e.contexto+".>", func(m *nats.Msg) {
		mu.Lock()
		vistos[m.Subject+" "+string(m.Data)]++
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}
	return func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		return maps.Clone(vistos)
	}
}

// Solo se notifican los eventos declarados, con el tenant de cada uno, y un
// evento que no se puede notificar no frena el outbox.
func TestEspejoUI(t *testing.T) {
	nc, js := testkit.NATS(t).Conectar(t)
	e := nuevoEntorno(t, js)
	vistos := e.notificados(t, nc)
	noNotificable := strings.Replace(e.tipo, ".Prueba.", ".Otra.", 1)

	want := map[string]int{}
	encolar := func(ctx context.Context, tipo string, data map[string]any) {
		t.Helper()
		ev, err := eventos.Nuevo(tipo, uuid.Must(uuid.NewV7()), 1, data)
		if err == nil {
			err = datos.InTenantTx(ctx, e.app, func(tx pgx.Tx) error { return eventos.Enqueue(ctx, tx, ev) })
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	errAntes := contador(t, "sv.ui.notificaciones", attribute.String("resultado", "error"))
	mismo := uuid.Must(uuid.NewV7()) // el mismo id en los dos tenants
	for _, ctx := range []context.Context{ctxA, ctxB} {
		tid, _ := tenant.From(ctx)
		for _, id := range []uuid.UUID{mismo, uuid.Must(uuid.NewV7())} {
			encolar(ctx, e.tipo, map[string]any{"pruebaId": id, "correo": "a@b.pe"})
			want["ui."+tid.String()+"."+e.contexto+".resultado."+id.String()+` {"__typename":"Prueba","id":"`+id.String()+`"}`] = 1
		}
		encolar(ctx, noNotificable, map[string]any{"pruebaId": mismo})
		encolar(ctx, e.tipo, map[string]any{"otro": 1})
	}
	correr(t, func(ctx context.Context) error {
		return eventos.RunRelay(ctx, e.relay, js, eventos.RelayOpts{EspejoUI: e.espejo()})
	})
	esperar(t, 30*time.Second, "outbox publicado y notificado", func() bool {
		return e.pendientes(t) == 0 && len(vistos()) >= len(want)
	})
	time.Sleep(300 * time.Millisecond) // por si llegara algo de más
	if got := vistos(); !maps.Equal(got, want) {
		t.Errorf("notificaciones:\n%v\nse esperaban:\n%v", got, want)
	}
	if n := mensajesEnStream(t, js, e.stream); n != 8 {
		t.Errorf("el stream tiene %d mensajes, se esperaban 8", n)
	}
	if n := contador(t, "sv.ui.notificaciones", attribute.String("resultado", "error")) - errAntes; n != 2 {
		t.Errorf("%d notificaciones con error, se esperaban 2", n)
	}
}

func TestEspejoUI_NoArrancaConConfiguracionInvalida(t *testing.T) {
	_, js := testkit.NATS(t).Conectar(t)
	e := nuevoEntorno(t, js)
	err := eventos.RunRelay(t.Context(), e.relay, js, eventos.RelayOpts{EspejoUI: eventos.EspejoUI{e.tipo: {}}})
	if err == nil {
		t.Fatal("se esperaba error")
	}
}
