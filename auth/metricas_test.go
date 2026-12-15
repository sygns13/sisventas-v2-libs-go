package auth_test

import (
	"net/http"
	"os"
	"testing"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
	"github.com/sygns13/sisventas-v2-libs-go/auth/testkit"
)

var lector = sdkmetric.NewManualReader()

func TestMain(m *testing.M) {
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(lector)))
	os.Exit(m.Run())
}

// verificaciones suma sv.auth.verificaciones con los atributos dados.
func verificaciones(t *testing.T, attrs ...attribute.KeyValue) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := lector.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "sv.auth.verificaciones" {
				continue
			}
			sum, _ := m.Data.(metricdata.Sum[int64])
			for _, p := range sum.DataPoints {
				todos := true
				for _, a := range attrs {
					if v, ok := p.Attributes.Value(a.Key); !ok || v != a.Value {
						todos = false
					}
				}
				if todos {
					total += p.Value
				}
			}
		}
	}
	return total
}

func TestMetricas_Verificaciones(t *testing.T) {
	// H-IDN-03 + H-IDN-02 (R132): cada servicio registra el motivo del rechazo.
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp)
	h := auth.HTTPMiddleware(v)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	cli := servidorGRPC(t, v, "catalogo:leer")

	attrs := func(transporte, resultado, motivo string) []attribute.KeyValue {
		return []attribute.KeyValue{
			attribute.String("transporte", transporte),
			attribute.String("resultado", resultado),
			attribute.String("motivo", motivo),
		}
	}
	casos := []struct {
		nombre string
		llamar func()
		attrs  []attribute.KeyValue
	}{
		{"http_aceptado", func() { servir(h, idp.Firmar(idp.Usuario(testkit.TenantA, "vendedor"))) }, attrs("http", "aceptado", "ok")},
		{"http_sin_token", func() { servir(h, "") }, attrs("http", "rechazado", "sin_token")},
		{"http_vencido", func() { servir(h, idp.Firmar(idp.Usuario(testkit.TenantA).Vence(timeHace(t, 120)))) }, attrs("http", "rechazado", "vencido")},
		{"http_plataforma_con_empresa", func() {
			servir(h, idp.Firmar(idp.Plataforma().Con("tenant", testkit.Tenant(map[uuid.UUID][]string{testkit.TenantA: nil}))))
		}, attrs("http", "rechazado", "tenant")},
		{"grpc_aceptado", func() {
			_, _ = cli.Check(conToken(t.Context(), idp.Firmar(idp.Servicio("svc-ventas"))), &healthpb.HealthCheckRequest{})
		}, attrs("grpc", "aceptado", "ok")},
		{"grpc_servicio_sin_client_id", func() {
			_, _ = cli.Check(conToken(t.Context(), idp.Firmar(idp.Servicio("svc-ventas").Sin("client_id"))), &healthpb.HealthCheckRequest{})
		}, attrs("grpc", "rechazado", "servicio")},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			antes := verificaciones(t, c.attrs...)
			c.llamar()
			if d := verificaciones(t, c.attrs...) - antes; d != 1 {
				t.Fatalf("sv.auth.verificaciones%v: +%d, se esperaba +1", c.attrs, d)
			}
		})
	}
}

func TestMetricas_SinJWKS(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	idp.Caer(true)
	v := nuevoVerificador(t, idp)
	h := auth.HTTPMiddleware(v)(http.NotFoundHandler())
	a := []attribute.KeyValue{attribute.String("transporte", "http"), attribute.String("resultado", "no_disponible"), attribute.String("motivo", "jwks")}
	antes := verificaciones(t, a...)
	if rec := servir(h, idp.Firmar(idp.Usuario(testkit.TenantA))); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("estado %d", rec.Code)
	}
	if d := verificaciones(t, a...) - antes; d != 1 {
		t.Fatalf("+%d, se esperaba +1", d)
	}
}
