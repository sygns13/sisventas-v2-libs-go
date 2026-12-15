package auth

import (
	"context"
	"errors"
	"log/slog"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// UnaryServerInterceptor exige un access token válido en el metadato
// authorization ("Bearer <token>") y deja el Principal (y su tenant) en el
// contexto. Errores: Unauthenticated; Unavailable si no hay JWKS.
func UnaryServerInterceptor(v Verifier) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ctx, err := autenticarGRPC(ctx, v)
		if err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// StreamServerInterceptor es UnaryServerInterceptor para streams.
func StreamServerInterceptor(v Verifier) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx, err := autenticarGRPC(ss.Context(), v)
		if err != nil {
			return err
		}
		return handler(srv, &streamConContexto{ServerStream: ss, ctx: ctx})
	}
}

type streamConContexto struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *streamConContexto) Context() context.Context { return s.ctx }

func autenticarGRPC(ctx context.Context, v Verifier) (context.Context, error) {
	var h string
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if vs := md.Get("authorization"); len(vs) > 0 {
			h = vs[0]
		}
	}
	raw, err := ExtraerBearer(h)
	var p Principal
	if err == nil {
		p, err = v.Verify(ctx, raw)
	}
	registrarVerificacion(ctx, "grpc", err)
	if err != nil {
		slog.DebugContext(ctx, "token rechazado", slog.String("motivo", Motivo(err)), slog.Any("error", err))
		return ctx, StatusGRPC(err)
	}
	return NewContext(ctx, p), nil
}

// AutorizarGRPC es Autorizar con el error ya traducido a un status de gRPC
// (para devolverlo tal cual desde el handler).
func AutorizarGRPC(ctx context.Context, perms ...string) error {
	if err := Autorizar(ctx, perms...); err != nil {
		return StatusGRPC(err)
	}
	return nil
}

// StatusGRPC traduce un error de auth a un status de gRPC: Unauthenticated,
// PermissionDenied o Unavailable (sin JWKS). nil → nil.
func StatusGRPC(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrJWKS):
		return status.Error(codes.Unavailable, "no se pueden verificar tokens por ahora")
	case errors.Is(err, ErrSinEmpresa), errors.Is(err, ErrPermiso), errors.Is(err, ErrNoServicio):
		return status.Error(codes.PermissionDenied, "permiso insuficiente")
	case errors.Is(err, ErrVencido):
		return status.Error(codes.Unauthenticated, "token vencido")
	default:
		return status.Error(codes.Unauthenticated, "token inválido o ausente")
	}
}

// FuenteToken entrega un access token (p. ej. *TokenSource).
type FuenteToken interface {
	Token(ctx context.Context) (string, error)
}

// CredencialesRPC agrega "authorization: Bearer <token>" a cada llamada gRPC
// saliente (grpc.WithPerRPCCredentials). textoPlano = true permite usarlas
// sin TLS: solo dentro de la red interna de Docker, sin puertos publicados
// (ADR-019 punto 4). grpc/credentials/oauth exige TLS siempre.
func CredencialesRPC(f FuenteToken, textoPlano bool) credentials.PerRPCCredentials {
	return credencialesRPC{f: f, textoPlano: textoPlano}
}

type credencialesRPC struct {
	f          FuenteToken
	textoPlano bool
}

func (c credencialesRPC) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	tok, err := c.f.Token(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "token de servicio: %v", err)
	}
	return map[string]string{"authorization": "Bearer " + tok}, nil
}

func (c credencialesRPC) RequireTransportSecurity() bool { return !c.textoPlano }
