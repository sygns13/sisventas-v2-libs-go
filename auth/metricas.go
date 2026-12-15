package auth

import (
	"context"
	"errors"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const nombreInstr = "github.com/sygns13/sisventas-v2-libs-go/auth"

// Métricas (OTLP, ADR-020). H-IDN-03: cada servicio registra el motivo de
// los rechazos con las mismas reglas que el borde (H-IDN-02, R132).
var (
	medidor = otel.Meter(nombreInstr)

	mVerificaciones, _ = medidor.Int64Counter("sv.auth.verificaciones",
		metric.WithDescription("Tokens verificados por HTTPMiddleware y los interceptores gRPC: resultado (aceptado, rechazado, no_disponible), motivo (auth.Motivo) y transporte (http, grpc)"))
)

// registrarVerificacion cuenta una verificación de token del transporte.
func registrarVerificacion(ctx context.Context, transporte string, err error) {
	resultado := "aceptado"
	switch {
	case errors.Is(err, ErrJWKS):
		resultado = "no_disponible"
	case err != nil:
		resultado = "rechazado"
	}
	mVerificaciones.Add(ctx, 1, metric.WithAttributes(
		attribute.String("resultado", resultado),
		attribute.String("motivo", Motivo(err)),
		attribute.String("transporte", transporte),
	))
}
