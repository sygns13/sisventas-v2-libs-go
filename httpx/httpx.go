// Package httpx arma el servidor HTTP común: chi con salud, request-id,
// OpenTelemetry (traceparent), log de acceso, recover, deadline por petición
// y errores RFC 9457 (ADR-007, ADR-020).
package httpx

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sygns13/sisventas-v2-libs-go/problem"
)

// Config del servidor; se lee con config.Load (p. ej. prefijo SV).
// Los valores cero se reemplazan por los defaults al crear el servidor.
type Config struct {
	Addr              string        `env:"HTTP_ADDR" default:":8080"`
	ReadHeaderTimeout time.Duration `env:"HTTP_READ_HEADER_TIMEOUT" default:"5s"`
	ReadTimeout       time.Duration `env:"HTTP_READ_TIMEOUT" default:"15s"`
	WriteTimeout      time.Duration `env:"HTTP_WRITE_TIMEOUT" default:"30s"`
	IdleTimeout       time.Duration `env:"HTTP_IDLE_TIMEOUT" default:"60s"`
	// HandlerTimeout: deadline del context de cada petición. Es cooperativo:
	// el handler debe respetar r.Context(); si no escribió nada al terminar
	// con el deadline vencido, se responde 503. Un handler que ignora el
	// contexto y supera WriteTimeout deja al cliente sin respuesta. Debe ser
	// menor que WriteTimeout; si no, se ajusta a WriteTimeout - 10 % (con aviso).
	HandlerTimeout time.Duration `env:"HTTP_HANDLER_TIMEOUT" default:"25s"`
	// ReadyTimeout: deadline de cada verificación de /health/ready.
	ReadyTimeout time.Duration `env:"HTTP_READY_TIMEOUT" default:"2s"`

	// Checks de /health/ready (BD, NATS…); los agregan datos/eventos.
	Checks []Check
	// Logger; nil = slog.Default().
	Logger *slog.Logger
}

// Check es una verificación de disponibilidad. Debe respetar ctx.
type Check struct {
	Name string
	Fn   func(ctx context.Context) error
}

func (c Config) withDefaults() Config {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	if c.Addr == "" {
		c.Addr = ":8080"
	}
	def(&c.ReadHeaderTimeout, 5*time.Second)
	def(&c.ReadTimeout, 15*time.Second)
	def(&c.WriteTimeout, 30*time.Second)
	def(&c.IdleTimeout, 60*time.Second)
	def(&c.HandlerTimeout, 25*time.Second)
	def(&c.ReadyTimeout, 2*time.Second)
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.HandlerTimeout >= c.WriteTimeout {
		ajustado := c.WriteTimeout - c.WriteTimeout/10
		c.Logger.Warn("HandlerTimeout >= WriteTimeout: se ajusta para poder responder 503",
			slog.Duration("handler_timeout", c.HandlerTimeout),
			slog.Duration("write_timeout", c.WriteTimeout),
			slog.Duration("ajustado", ajustado))
		c.HandlerTimeout = ajustado
	}
	return c
}

// NewServer crea el *http.Server con Handler(cfg, routes) y los timeouts de cfg.
// Usar Run para servir con apagado ordenado.
func NewServer(cfg Config, routes func(r chi.Router)) *http.Server {
	cfg = cfg.withDefaults() // ya ajustado: Handler no repite el aviso
	return &http.Server{
		Addr:              cfg.Addr,
		Handler:           Handler(cfg, routes),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		ErrorLog:          slog.NewLogLogger(cfg.Logger.Handler(), slog.LevelWarn),
	}
}

// Handler devuelve el router con middlewares, salud y las rutas del servicio.
func Handler(cfg Config, routes func(r chi.Router)) http.Handler {
	cfg = cfg.withDefaults()
	r := chi.NewRouter()
	r.Use(core(cfg))
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		problem.Write(w, r, problem.NotFound("Recurso no encontrado."))
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		problem.Write(w, r, problem.New(http.StatusMethodNotAllowed, "Método no permitido."))
	})
	r.Get("/health/live", live)
	r.Get("/health/ready", ready(cfg))
	if routes != nil {
		routes(r)
	}
	return traced(r)
}

// Run sirve srv hasta que ctx termine y luego apaga con un plazo grace.
func Run(ctx context.Context, srv *http.Server, grace time.Duration) error {
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	return Serve(ctx, srv, ln, grace)
}

// Serve es Run sobre un listener existente. Al terminar ctx deja de aceptar
// conexiones y espera hasta grace a las peticiones en curso; vencido el plazo,
// cancela sus contextos y cierra las conexiones que queden.
func Serve(ctx context.Context, srv *http.Server, ln net.Listener, grace time.Duration) error {
	base, cancelBase := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelBase()
	srv.BaseContext = func(net.Listener) context.Context { return base }
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(base, grace)
	defer cancel()
	err := srv.Shutdown(sctx)
	if err != nil {
		// Plazo vencido: cortar handlers (ADR-007) y conexiones activas.
		cancelBase()
		err = errors.Join(err, srv.Close())
	}
	if e := <-errc; !errors.Is(e, http.ErrServerClosed) {
		err = errors.Join(err, e)
	}
	return err
}

func esSalud(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/health/") }
