package auth

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
	"golang.org/x/sync/singleflight"

	"github.com/sygns13/sisventas-v2-libs-go/httpx"
)

// ConfigServicio de la cuenta de servicio (client_credentials, H-IDN-07). Se
// carga con config.Load[auth.ConfigServicio]("SV_IDP"); el compose mapea
// SV_IDP_CLIENT_<SVC>_SECRET de .env a SV_IDP_CLIENT_SECRET del contenedor.
type ConfigServicio struct {
	// TokenURL del IdP; dentro de Docker la interna, p. ej.
	// http://keycloak:8080/realms/sisventas/protocol/openid-connect/token.
	TokenURL     string   `env:"TOKEN_URL" required:"true"`
	ClientID     string   `env:"CLIENT_ID" required:"true"`
	ClientSecret string   `env:"CLIENT_SECRET" required:"true"`
	Scopes       []string `env:"CLIENT_SCOPES"`
	// Margen: el token en caché se renueva cuando le queda menos que esto
	// (design §6.3: exp − 60 s).
	Margen time.Duration `env:"CLIENT_MARGEN" default:"60s"`
	// Timeout de cada pedido de token.
	Timeout time.Duration `env:"CLIENT_TIMEOUT" default:"10s"`

	// HTTPClient; nil = httpx.NewClient(Timeout).
	HTTPClient *http.Client `env:"-"`
}

// TokenSource entrega el access token de la cuenta de servicio, en caché
// hasta Margen antes de vencer. Seguro para uso concurrente: los pedidos
// simultáneos comparten una sola llamada al IdP.
type TokenSource struct {
	cc      clientcredentials.Config
	margen  time.Duration
	timeout time.Duration
	http    *http.Client
	ahora   func() time.Time

	mu  sync.Mutex
	tok *oauth2.Token
	sf  singleflight.Group
}

// NuevoTokenSource crea la fuente de tokens (no pide ningún token aún).
func NuevoTokenSource(cfg ConfigServicio) (*TokenSource, error) {
	if cfg.TokenURL == "" || cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("auth: ConfigServicio requiere TokenURL, ClientID y ClientSecret")
	}
	if cfg.Margen < 0 {
		return nil, errors.New("auth: ConfigServicio.Margen negativo")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = httpx.NewClient(cfg.Timeout)
	}
	return &TokenSource{
		cc: clientcredentials.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			TokenURL:     cfg.TokenURL,
			Scopes:       cfg.Scopes,
			AuthStyle:    oauth2.AuthStyleInHeader,
		},
		margen:  cfg.Margen,
		timeout: cfg.Timeout,
		http:    cfg.HTTPClient,
		ahora:   time.Now,
	}, nil
}

// Token devuelve un access token vigente. Respeta ctx: si termina antes de
// que llegue el token devuelve ctx.Err() (el pedido en curso sigue, acotado
// por Timeout, y su resultado queda en caché para el siguiente).
func (s *TokenSource) Token(ctx context.Context) (string, error) {
	if t := s.enCache(); t != "" {
		return t, nil
	}
	ch := s.sf.DoChan("token", func() (any, error) {
		if t := s.enCache(); t != "" {
			return t, nil
		}
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.timeout)
		defer cancel()
		tok, err := s.cc.Token(context.WithValue(cctx, oauth2.HTTPClient, s.http))
		if err != nil {
			return "", err
		}
		s.mu.Lock()
		s.tok = tok
		s.mu.Unlock()
		return tok.AccessToken, nil
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return "", r.Err
		}
		return r.Val.(string), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (s *TokenSource) enCache() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tok == nil || s.tok.AccessToken == "" || s.tok.Expiry.IsZero() {
		return "" // sin expires_in no se cachea
	}
	if s.tok.Expiry.Sub(s.ahora()) <= s.margen {
		return ""
	}
	return s.tok.AccessToken
}

// Transport agrega "Authorization: Bearer <token>" a cada petición HTTP
// saliente. base nil = http.DefaultTransport.
func Transport(f FuenteToken, base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return transporte{f: f, base: base}
}

type transporte struct {
	f    FuenteToken
	base http.RoundTripper
}

func (t transporte) RoundTrip(r *http.Request) (*http.Response, error) {
	tok, err := t.f.Token(r.Context())
	if err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	r2 := r.Clone(r.Context())
	r2.Header.Set("Authorization", "Bearer "+tok)
	return t.base.RoundTrip(r2)
}
