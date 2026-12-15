package auth_test

import (
	"context"
	"errors"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/sygns13/sisventas-v2-libs-go/auth"
	"github.com/sygns13/sisventas-v2-libs-go/auth/testkit"
)

// servidorGRPC levanta el servicio de salud de gRPC protegido por auth y
// por el permiso perm (vía AutorizarGRPC) sobre bufconn.
func servidorGRPC(t *testing.T, v auth.Verifier, perm string, opts ...grpc.DialOption) healthpb.HealthClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(
		grpc.ChainUnaryInterceptor(auth.UnaryServerInterceptor(v),
			func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
				if err := auth.AutorizarGRPC(ctx, perm); err != nil {
					return nil, err
				}
				return h(ctx, req)
			}),
		grpc.ChainStreamInterceptor(auth.StreamServerInterceptor(v),
			func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
				if err := auth.AutorizarGRPC(ss.Context(), perm); err != nil {
					return err
				}
				return h(srv, ss)
			}),
	)
	healthpb.RegisterHealthServer(srv, health.NewServer())
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	opts = append([]grpc.DialOption{
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}, opts...)
	cc, err := grpc.NewClient("passthrough:///bufnet", opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return healthpb.NewHealthClient(cc)
}

func conToken(ctx context.Context, tok string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tok)
}

func TestGRPC_Unary(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp)
	cli := servidorGRPC(t, v, "catalogo:leer")
	ctx := t.Context()

	casos := []struct {
		nombre string
		ctx    context.Context
		codigo codes.Code
	}{
		{"sin_token", ctx, codes.Unauthenticated},
		{"vendedor", conToken(ctx, idp.Firmar(idp.Usuario(testkit.TenantA, "vendedor"))), codes.OK},
		{"vencido", conToken(ctx, idp.Firmar(idp.Usuario(testkit.TenantA, "vendedor").Vence(timeHace(t, 120)))), codes.Unauthenticated},
		{"sin_permiso", conToken(ctx, idp.Firmar(idp.Usuario(testkit.TenantA, "cajero"))), codes.PermissionDenied},
		{"platform_admin", conToken(ctx, idp.Firmar(idp.Plataforma())), codes.PermissionDenied},
		{"servicio", conToken(ctx, idp.Firmar(idp.Servicio("svc-ventas"))), codes.OK},
		{"basura", conToken(ctx, "x"), codes.Unauthenticated},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			_, err := cli.Check(c.ctx, &healthpb.HealthCheckRequest{})
			if status.Code(err) != c.codigo {
				t.Fatalf("código %v (%v), se esperaba %v", status.Code(err), err, c.codigo)
			}
		})
	}
}

func TestGRPC_Stream(t *testing.T) {
	idp := testkit.NuevoIdP(t)
	v := nuevoVerificador(t, idp)
	cli := servidorGRPC(t, v, "catalogo:leer")

	recibir := func(ctx context.Context) error {
		st, err := cli.Watch(ctx, &healthpb.HealthCheckRequest{})
		if err != nil {
			return err
		}
		_, err = st.Recv()
		return err
	}
	if err := recibir(t.Context()); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("sin token: %v", err)
	}
	if err := recibir(conToken(t.Context(), idp.Firmar(idp.Usuario(testkit.TenantA, "cajero")))); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("sin permiso: %v", err)
	}
	if err := recibir(conToken(t.Context(), idp.Firmar(idp.Usuario(testkit.TenantA, "vendedor")))); err != nil {
		t.Fatalf("válido: %v", err)
	}
}

func TestGRPC_CredencialesRPC(t *testing.T) {
	// Llamada de servicio a servicio: client_credentials + credencial por RPC
	// en texto plano (red interna, ADR-019 punto 4).
	idp := testkit.NuevoIdP(t)
	idp.RegistrarCliente("svc-ventas", "secreto-de-prueba")
	v := nuevoVerificador(t, idp)
	ts, err := auth.NuevoTokenSource(auth.ConfigServicio{TokenURL: idp.TokenURL(), ClientID: "svc-ventas", ClientSecret: "secreto-de-prueba"})
	if err != nil {
		t.Fatal(err)
	}
	cli := servidorGRPC(t, v, "catalogo:leer", grpc.WithPerRPCCredentials(auth.CredencialesRPC(ts, true)))
	for range 3 {
		if _, err := cli.Check(t.Context(), &healthpb.HealthCheckRequest{}); err != nil {
			t.Fatal(err)
		}
	}
	if n := idp.PeticionesToken(); n != 1 {
		t.Fatalf("pedidos de token %d, se esperaba 1 (caché)", n)
	}

	if auth.CredencialesRPC(ts, false).RequireTransportSecurity() != true || auth.CredencialesRPC(ts, true).RequireTransportSecurity() {
		t.Fatal("RequireTransportSecurity")
	}
	malo, _ := auth.NuevoTokenSource(auth.ConfigServicio{TokenURL: idp.TokenURL(), ClientID: "svc-ventas", ClientSecret: "otro"})
	if _, err := auth.CredencialesRPC(malo, true).GetRequestMetadata(t.Context()); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("secreto incorrecto: %v", err)
	}
}

func TestStatusGRPC(t *testing.T) {
	casos := map[error]codes.Code{
		nil:                  codes.OK,
		auth.ErrJWKS:         codes.Unavailable,
		auth.ErrSinEmpresa:   codes.PermissionDenied,
		auth.ErrPermiso:      codes.PermissionDenied,
		auth.ErrNoServicio:   codes.PermissionDenied,
		auth.ErrVencido:      codes.Unauthenticated,
		auth.ErrFirma:        codes.Unauthenticated,
		auth.ErrSinPrincipal: codes.Unauthenticated,
		errors.New("x"):      codes.Unauthenticated,
	}
	for err, want := range casos {
		if got := status.Code(auth.StatusGRPC(err)); got != want {
			t.Errorf("StatusGRPC(%v) = %v, want %v", err, got, want)
		}
	}
	if err := auth.AutorizarGRPC(context.Background()); status.Code(err) != codes.Unauthenticated {
		t.Fatal(err)
	}
}
