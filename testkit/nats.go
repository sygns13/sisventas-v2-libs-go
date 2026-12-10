package testkit

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// ImagenNATS es la de SV_IMG_NATS en plataforma/versions.env. La variable de
// entorno SV_IMG_NATS la sobrescribe.
const ImagenNATS = "nats:2.15.3-alpine"

const puertoNATS = "4222/tcp"

// ContenedorNATS es un servidor NATS con JetStream en Testcontainers.
type ContenedorNATS struct {
	c *testcontainers.DockerContainer
}

// IniciarNATS levanta un NATS con JetStream (almacenamiento en archivo
// dentro del contenedor: sobrevive a Detener/Reanudar). Terminar lo elimina;
// si el proceso muere antes, lo elimina Ryuk.
func IniciarNATS(ctx context.Context) (*ContenedorNATS, error) {
	img := os.Getenv("SV_IMG_NATS")
	if img == "" {
		img = ImagenNATS
	}
	c, err := testcontainers.Run(ctx, img,
		testcontainers.WithCmd("-js", "-sd", "/data"),
		testcontainers.WithExposedPorts(puertoNATS),
		testcontainers.WithWaitStrategy(wait.ForListeningPort(puertoNATS).WithStartupTimeout(time.Minute)),
	)
	if err != nil {
		if c != nil {
			_ = c.Terminate(context.WithoutCancel(ctx))
		}
		return nil, fmt.Errorf("testkit: iniciar nats: %w", err)
	}
	return &ContenedorNATS{c: c}, nil
}

// Terminar elimina el contenedor.
func (n *ContenedorNATS) Terminar(ctx context.Context) error { return n.c.Terminate(ctx) }

// URL actual del servidor. Cambia tras Detener/Reanudar (otro puerto en el
// host): los clientes que deban sobrevivir a eso usan Dialer.
func (n *ContenedorNATS) URL(ctx context.Context) (string, error) {
	return n.c.PortEndpoint(ctx, puertoNATS, "nats")
}

// Detener para el contenedor (prueba de caos): los clientes quedan
// reconectando.
func (n *ContenedorNATS) Detener(ctx context.Context) error {
	espera := 10 * time.Second
	return n.c.Stop(ctx, &espera)
}

// Reanudar arranca otra vez el contenedor detenido, con sus streams.
func (n *ContenedorNATS) Reanudar(ctx context.Context) error { return n.c.Start(ctx) }

// Dialer es una opción de cliente que siempre marca al puerto actual del
// contenedor (ignora el de la URL), para reconectar tras Reanudar.
func (n *ContenedorNATS) Dialer() nats.Option { return nats.SetCustomDialer(dialerNATS{n}) }

type dialerNATS struct{ n *ContenedorNATS }

func (d dialerNATS) Dial(network, _ string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	host, err := d.n.c.Host(ctx)
	if err != nil {
		return nil, err
	}
	p, err := d.n.c.MappedPort(ctx, puertoNATS)
	if err != nil {
		return nil, err
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, net.JoinHostPort(host, p.Port()))
}

var (
	natsCompartido     *ContenedorNATS
	natsCompartidoErr  error
	natsCompartidoOnce sync.Once
)

// NATS devuelve el contenedor compartido por el binario de pruebas (no se
// debe detener: para caos, IniciarNATS). Con -short salta la prueba.
func NATS(t testing.TB) *ContenedorNATS {
	t.Helper()
	if testing.Short() {
		t.Skip("integración con Testcontainers: se omite con -short")
	}
	natsCompartidoOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		natsCompartido, natsCompartidoErr = IniciarNATS(ctx)
	})
	if natsCompartidoErr != nil {
		t.Fatal(natsCompartidoErr)
	}
	return natsCompartido
}

// Conectar abre un cliente con Dialer y lo cierra al terminar la prueba.
func (n *ContenedorNATS) Conectar(t testing.TB) (*nats.Conn, jetstream.JetStream) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	url, err := n.URL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := nats.Connect(url, n.Dialer(), nats.MaxReconnects(-1), nats.ReconnectWait(500*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	return nc, js
}

// CrearStreams crea (o actualiza) el stream de cada contexto como los de
// plataforma/nats/streams (sv.<ctx>.>, archivo, Duplicates 2 min) y el
// stream DLQ (sv.dlq.>). Usar contextos distintos por prueba.
func CrearStreams(t testing.TB, js jetstream.JetStream, contextos ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfgs := []jetstream.StreamConfig{{Name: "DLQ", Subjects: []string{"sv.dlq.>"}}}
	for _, c := range contextos {
		cfgs = append(cfgs, jetstream.StreamConfig{Name: strings.ToUpper(c), Subjects: []string{"sv." + c + ".>"}})
	}
	for _, cfg := range cfgs {
		cfg.Storage = jetstream.FileStorage
		cfg.Retention = jetstream.LimitsPolicy
		cfg.Duplicates = 2 * time.Minute
		if _, err := js.CreateOrUpdateStream(ctx, cfg); err != nil {
			t.Fatalf("testkit: stream %s: %v", cfg.Name, err)
		}
	}
}
