package eventos

import (
	"log/slog"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"

	"github.com/sygns13/sisventas-v2-libs-go/httpx"
)

// Config de la conexión a NATS; se lee con config.Load (prefijo SV).
// En local, usuario y contraseña por servicio (plataforma/nats); en
// producción, nkeys (T10).
type Config struct {
	URL      string `env:"NATS_URL" default:"nats://nats:4222"`
	Usuario  string `env:"NATS_USER"`
	Password string `env:"NATS_PASSWORD"`
}

// Connect abre la conexión a NATS y su contexto JetStream. nombre identifica
// al cliente en el servidor (p. ej. el servicio). Si NATS no está disponible
// no falla: reintenta en segundo plano sin límite (el outbox conserva los
// eventos y /health/ready lo refleja con Check). Sin búfer de reconexión:
// publicar sin conexión falla al instante y el relay reintenta. opts se
// agregan al final (p. ej. un dialer en pruebas). Cerrar con nc.Drain().
//
// Usar una conexión para el relay y otra para los consumidores: aísla la
// publicación de la carga de los consumidores y, con NATS detrás del reenvío
// de puertos de Docker Desktop, compartirla sumó ~40 ms por publicación
// (medido en 01 T6).
func Connect(nombre string, cfg Config, opts ...nats.Option) (*nats.Conn, jetstream.JetStream, error) {
	log := slog.Default().With(slog.String("componente", "nats"))
	base := []nats.Option{
		nats.Name(nombre),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(time.Second),
		nats.ReconnectBufSize(-1),
		nats.RetryOnFailedConnect(true),
		nats.Timeout(5 * time.Second),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			if err != nil {
				log.Warn("desconectado de NATS", slog.Any("error", err))
			}
		}),
		nats.ReconnectHandler(func(*nats.Conn) { log.Info("reconectado a NATS") }),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) {
			log.Warn("error asíncrono de NATS", slog.Any("error", err))
		}),
	}
	if cfg.Usuario != "" {
		base = append(base, nats.UserInfo(cfg.Usuario, cfg.Password))
	}
	nc, err := nats.Connect(cfg.URL, append(base, opts...)...)
	if err != nil {
		return nil, nil, err
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, nil, err
	}
	return nc, js, nil
}

// Check es la verificación de NATS para /health/ready: un PING al servidor
// dentro del deadline del check.
func Check(nc *nats.Conn) httpx.Check {
	return httpx.Check{Name: "nats", Fn: nc.FlushWithContext}
}

// Métricas (OTLP, ADR-020). sv.eventos.dlq alimenta la alerta de la DLQ.
var (
	medidor = otel.Meter(nombreInstr)

	mPublicados, _ = medidor.Int64Counter("sv.outbox.publicados",
		metric.WithDescription("Eventos del outbox publicados en NATS (duplicado: JetStream ya lo tenía)"))
	mErroresRelay, _ = medidor.Int64Counter("sv.outbox.errores",
		metric.WithDescription("Lotes del relay que fallaron (NATS o BD no disponibles)"))
	mLatencia, _ = medidor.Float64Histogram("sv.outbox.latencia", metric.WithUnit("s"),
		metric.WithDescription("Desde el INSERT en outbox hasta el PubAck de JetStream"))
	mProcesados, _ = medidor.Int64Counter("sv.eventos.procesados",
		metric.WithDescription("Mensajes procesados por consumidor y resultado (ok, duplicado, reintento, dlq)"))
	mDLQ, _ = medidor.Int64Counter("sv.eventos.dlq",
		metric.WithDescription("Eventos enviados a la DLQ (alerta)"))
)
