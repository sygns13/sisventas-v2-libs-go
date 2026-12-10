// Package obs configura OpenTelemetry (trazas, métricas y logs por OTLP al
// collector) y el logger slog JSON del servicio (ADR-020).
package obs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"

	"github.com/sygns13/sisventas-v2-libs-go/config"
)

// Config de observabilidad; se lee con prefijo SV (design §9).
type Config struct {
	// Endpoint OTLP gRPC, p. ej. http://otel-collector:4317. Vacío: sin exportar
	// (las trazas igual se generan para propagar traceparent y loguear trace_id).
	OTelEndpoint string `env:"OTEL_ENDPOINT"`
	Env          string `env:"ENV" default:"local"`
	LogLevel     string `env:"LOG_LEVEL" default:"info"`
	Version      string `env:"VERSION" default:"dev"`
}

// Setup lee Config del entorno (prefijo SV) y llama a SetupWith.
func Setup(ctx context.Context, svc string) (shutdown func(context.Context) error, err error) {
	cfg, err := config.Load[Config]("SV")
	if err != nil {
		return nil, err
	}
	return SetupWith(ctx, svc, cfg)
}

// SetupWith registra los proveedores globales de OTel, el propagador W3C
// (traceparent, baggage) y slog.Default (JSON a stdout + OTLP).
// shutdown vacía y cierra los exportadores; llamarlo con un deadline.
func SetupWith(ctx context.Context, svc string, cfg Config) (shutdown func(context.Context) error, err error) {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		return nil, fmt.Errorf("obs: SV_LOG_LEVEL inválido: %w", err)
	}
	res, err := resource.Merge(resource.Default(), resource.NewWithAttributes(semconv.SchemaURL,
		semconv.ServiceName(svc),
		semconv.ServiceVersion(cfg.Version),
		semconv.DeploymentEnvironmentNameKey.String(cfg.Env),
	))
	if err != nil {
		return nil, fmt.Errorf("obs: recurso: %w", err)
	}

	var closers []func(context.Context) error
	shutdown = func(ctx context.Context) error {
		var errs []error
		for i := len(closers) - 1; i >= 0; i-- {
			errs = append(errs, closers[i](ctx))
		}
		return errors.Join(errs...)
	}

	// fallar cierra lo ya creado; los globales se registran solo si todo salió bien.
	fallar := func(msg string, err error) (func(context.Context) error, error) {
		_ = shutdown(ctx)
		return nil, fmt.Errorf("obs: %s: %w", msg, err)
	}

	tpOpts := []sdktrace.TracerProviderOption{sdktrace.WithResource(res)}
	handlers := fanout{slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl})}
	var mp *sdkmetric.MeterProvider
	var lp *sdklog.LoggerProvider

	if cfg.OTelEndpoint != "" {
		// Los exportadores gRPC conectan de forma perezosa: no bloquean aquí.
		te, err := otlptracegrpc.New(ctx, otlptracegrpc.WithEndpointURL(cfg.OTelEndpoint))
		if err != nil {
			return fallar("exportador de trazas", err)
		}
		closers = append(closers, te.Shutdown)
		tpOpts = append(tpOpts, sdktrace.WithBatcher(te))

		me, err := otlpmetricgrpc.New(ctx, otlpmetricgrpc.WithEndpointURL(cfg.OTelEndpoint))
		if err != nil {
			return fallar("exportador de métricas", err)
		}
		mp = sdkmetric.NewMeterProvider(sdkmetric.WithResource(res),
			sdkmetric.WithReader(sdkmetric.NewPeriodicReader(me)))
		closers = append(closers, mp.Shutdown)

		le, err := otlploggrpc.New(ctx, otlploggrpc.WithEndpointURL(cfg.OTelEndpoint))
		if err != nil {
			return fallar("exportador de logs", err)
		}
		lp = sdklog.NewLoggerProvider(sdklog.WithResource(res),
			sdklog.WithProcessor(sdklog.NewBatchProcessor(le)))
		closers = append(closers, lp.Shutdown)
		handlers = append(handlers, levelFilter{min: lvl,
			Handler: otelslog.NewHandler(svc, otelslog.WithLoggerProvider(lp))})
	}

	// tp.Shutdown cierra también te; te.Shutdown repetido no falla.
	tp := sdktrace.NewTracerProvider(tpOpts...)
	closers = append(closers, tp.Shutdown)

	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{}, propagation.Baggage{}))
	otel.SetTracerProvider(tp)
	if mp != nil {
		otel.SetMeterProvider(mp)
	}
	if lp != nil {
		otel.SetLoggerProvider(lp)
	}
	slog.SetDefault(slog.New(NewHandler(handlers)))
	return shutdown, nil
}

// levelFilter aplica el nivel mínimo a un handler que no lo soporta.
type levelFilter struct {
	slog.Handler
	min slog.Level
}

func (l levelFilter) Enabled(ctx context.Context, lv slog.Level) bool {
	return lv >= l.min && l.Handler.Enabled(ctx, lv)
}

func (l levelFilter) WithAttrs(as []slog.Attr) slog.Handler {
	return levelFilter{Handler: l.Handler.WithAttrs(as), min: l.min}
}

func (l levelFilter) WithGroup(n string) slog.Handler {
	return levelFilter{Handler: l.Handler.WithGroup(n), min: l.min}
}
