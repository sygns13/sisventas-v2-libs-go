package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/singleflight"
)

const maxRespuesta = 1 << 20 // discovery y JWKS: 1 MiB como máximo

// jwks es la caché en memoria de las claves públicas del IdP (design §4):
// carga al iniciar, refresco periódico y refresco al ver un kid desconocido
// como máximo una vez cada RefrescoMin. Si el IdP no responde se siguen
// usando las claves cargadas (IDN-NF5).
type jwks struct {
	http        *http.Client
	issuer      string
	url         string // jwks_uri; vacía hasta la discovery
	refresco    time.Duration
	refrescoMin time.Duration
	log         *slog.Logger
	ahora       func() time.Time

	mu      sync.RWMutex
	claves  map[string][]jose.JSONWebKey // por kid
	intento time.Time                    // última descarga intentada
	sf      singleflight.Group
}

// clave devuelve la clave pública para kid y alg. Si kid no está, refresca
// (como máximo una vez cada RefrescoMin) y vuelve a buscar. Las peticiones
// que llegan durante una descarga en curso la esperan.
func (j *jwks) clave(ctx context.Context, kid, alg string) (any, error) {
	if k, ok := j.buscar(kid, alg); ok {
		return k, nil
	}
	if err := j.refrescarCompartido(ctx, "kid", false); err != nil && ctx.Err() == nil && !errors.Is(err, errLimitado) {
		j.log.WarnContext(ctx, "no se pudo refrescar el JWKS", slog.Any("error", err))
	}
	if k, ok := j.buscar(kid, alg); ok {
		return k, nil
	}
	if !j.cargadas() {
		return nil, ErrJWKS
	}
	return nil, errorf(ErrKIDDesconocido, "kid %q", kid)
}

var errLimitado = errors.New("jwks: refresco limitado por RefrescoMin")

func (j *jwks) buscar(kid, alg string) (any, bool) {
	j.mu.RLock()
	defer j.mu.RUnlock()
	for _, k := range j.claves[kid] {
		if k.Algorithm == "" || k.Algorithm == alg {
			return k.Key, true
		}
	}
	return nil, false
}

func (j *jwks) cargadas() bool {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return len(j.claves) > 0
}

// refrescarCompartido agrupa las descargas concurrentes (singleflight por
// clave: "kid" respeta RefrescoMin, "periodico" no). La descarga no se
// cancela si el que la inició se va; cada llamador deja de esperar cuando
// su ctx termina.
func (j *jwks) refrescarCompartido(ctx context.Context, clave string, forzar bool) error {
	ch := j.sf.DoChan(clave, func() (any, error) {
		if !forzar {
			j.mu.RLock()
			limitado := j.ahora().Sub(j.intento) < j.refrescoMin
			j.mu.RUnlock()
			if limitado {
				return nil, errLimitado
			}
		}
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return nil, j.refrescar(cctx)
	})
	select {
	case r := <-ch:
		return r.Err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// refrescar descarga el JWKS (y antes la discovery si hace falta) y
// reemplaza las claves. Si falla o el JWKS no trae claves de firma, conserva
// las anteriores.
func (j *jwks) refrescar(ctx context.Context) error {
	j.mu.Lock()
	j.intento = j.ahora()
	url := j.url
	j.mu.Unlock()

	if url == "" {
		u, err := j.descubrir(ctx)
		if err != nil {
			return err
		}
		j.mu.Lock()
		j.url = u
		j.mu.Unlock()
		url = u
	}

	var set jose.JSONWebKeySet
	if err := j.getJSON(ctx, url, &set); err != nil {
		return fmt.Errorf("jwks: %w", err)
	}
	claves := map[string][]jose.JSONWebKey{}
	for _, k := range set.Keys {
		if k.KeyID == "" || (k.Use != "" && k.Use != "sig") || !k.Valid() {
			continue // p. ej. la clave RSA-OAEP (use = enc) del JWKS de Keycloak
		}
		if !k.IsPublic() {
			k = k.Public()
		}
		if _, simetrica := k.Key.([]byte); simetrica || k.Key == nil {
			continue
		}
		claves[k.KeyID] = append(claves[k.KeyID], k)
	}
	if len(claves) == 0 {
		return fmt.Errorf("jwks: %s no trae claves de firma", url)
	}
	j.mu.Lock()
	j.claves = claves
	j.mu.Unlock()
	return nil
}

func (j *jwks) descubrir(ctx context.Context) (string, error) {
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	u := strings.TrimRight(j.issuer, "/") + "/.well-known/openid-configuration"
	if err := j.getJSON(ctx, u, &doc); err != nil {
		return "", fmt.Errorf("discovery: %w", err)
	}
	if doc.Issuer != j.issuer {
		return "", fmt.Errorf("discovery: issuer %q, se esperaba %q", doc.Issuer, j.issuer)
	}
	if doc.JWKSURI == "" {
		return "", fmt.Errorf("discovery: sin jwks_uri")
	}
	return doc.JWKSURI, nil
}

func (j *jwks) getJSON(ctx context.Context, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	res, err := j.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxRespuesta))
		return fmt.Errorf("GET %s: estado %d", url, res.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxRespuesta)).Decode(v); err != nil {
		return fmt.Errorf("GET %s: %w", url, err)
	}
	return nil
}

// bucle refresca cada Refresco (cada RefrescoMin mientras no haya claves)
// hasta que ctx termine.
func (j *jwks) bucle(ctx context.Context) {
	for {
		espera := j.refresco
		if !j.cargadas() {
			espera = j.refrescoMin
		}
		t := time.NewTimer(espera)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		if err := j.refrescarCompartido(ctx, "periodico", true); err != nil && ctx.Err() == nil {
			j.log.WarnContext(ctx, "no se pudo refrescar el JWKS; se siguen usando las claves en caché",
				slog.Any("error", err))
		}
	}
}
