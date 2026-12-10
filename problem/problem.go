// Package problem implementa errores HTTP según RFC 9457
// (application/problem+json).
package problem

import (
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"

	"github.com/sygns13/sisventas-v2-libs-go/obs"
)

// ContentType de RFC 9457.
const ContentType = "application/problem+json"

// Problem es un detalle de problema RFC 9457. Implementa error.
// Extensions se serializan como miembros de primer nivel.
type Problem struct {
	Type       string         // URI; vacío = "about:blank"
	Title      string         // vacío = texto del estado HTTP
	Status     int            // código HTTP
	Detail     string         // explicación para el cliente; sin datos internos
	Instance   string         // URI de la ocurrencia; vacío = ruta de la petición
	Extensions map[string]any // p. ej. "errors" en validación
	cause      error
}

// New crea un Problem con estado y detalle.
func New(status int, detail string) *Problem {
	return &Problem{Status: status, Detail: detail}
}

func BadRequest(detail string) *Problem   { return New(http.StatusBadRequest, detail) }
func Unauthorized(detail string) *Problem { return New(http.StatusUnauthorized, detail) }
func Forbidden(detail string) *Problem    { return New(http.StatusForbidden, detail) }
func NotFound(detail string) *Problem     { return New(http.StatusNotFound, detail) }
func Conflict(detail string) *Problem     { return New(http.StatusConflict, detail) }

// Validation crea un 422 con el mapa campo → mensaje en la extensión "errors".
func Validation(detail string, errs map[string]string) *Problem {
	p := New(http.StatusUnprocessableEntity, detail)
	if len(errs) > 0 {
		p = p.With("errors", errs)
	}
	return p
}

// Internal crea un 500 genérico; cause se registra en el log, nunca se envía.
func Internal(cause error) *Problem {
	p := New(http.StatusInternalServerError, "Error interno del servidor.")
	p.cause = cause
	return p
}

// With devuelve una copia con una extensión adicional.
func (p *Problem) With(key string, v any) *Problem {
	c := *p
	c.Extensions = maps.Clone(p.Extensions)
	if c.Extensions == nil {
		c.Extensions = map[string]any{}
	}
	c.Extensions[key] = v
	return &c
}

func (p *Problem) Error() string {
	s := http.StatusText(p.Status)
	if p.Detail != "" {
		s += ": " + p.Detail
	}
	return s
}

func (p *Problem) Unwrap() error { return p.cause }

// LogValue hace que slog registre el texto del error y su causa, no el JSON.
func (p *Problem) LogValue() slog.Value {
	if p.cause != nil {
		return slog.StringValue(p.Error() + " (causa: " + p.cause.Error() + ")")
	}
	return slog.StringValue(p.Error())
}

var reservados = map[string]bool{"type": true, "title": true, "status": true, "detail": true, "instance": true}

// MarshalJSON aplica los valores por defecto de RFC 9457 y aplana extensiones.
func (p *Problem) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, 5+len(p.Extensions))
	for k, v := range p.Extensions {
		if !reservados[k] {
			m[k] = v
		}
	}
	m["type"] = p.Type
	if p.Type == "" {
		m["type"] = "about:blank"
	}
	m["title"] = p.Title
	if p.Title == "" {
		m["title"] = http.StatusText(p.Status)
	}
	m["status"] = p.Status
	if p.Detail != "" {
		m["detail"] = p.Detail
	}
	if p.Instance != "" {
		m["instance"] = p.Instance
	}
	return json.Marshal(m)
}

// UnmarshalJSON lee un documento RFC 9457 (útil en clientes y pruebas).
func (p *Problem) UnmarshalJSON(b []byte) error {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	*p = Problem{}
	p.Type, _ = m["type"].(string)
	p.Title, _ = m["title"].(string)
	if s, ok := m["status"].(float64); ok {
		p.Status = int(s)
	}
	p.Detail, _ = m["detail"].(string)
	p.Instance, _ = m["instance"].(string)
	for k, v := range m {
		if !reservados[k] {
			if p.Extensions == nil {
				p.Extensions = map[string]any{}
			}
			p.Extensions[k] = v
		}
	}
	return nil
}

// From convierte cualquier error en Problem: si err contiene un *Problem lo
// usa; si no, devuelve Internal(err).
func From(err error) *Problem {
	var p *Problem
	if errors.As(err, &p) {
		return p
	}
	return Internal(err)
}

// Write escribe err como application/problem+json. Agrega instance (ruta) y
// request_id. Los 500 se registran con su causa.
func Write(w http.ResponseWriter, r *http.Request, err error) {
	p := preparar(r, err)
	if p.Status == http.StatusInternalServerError {
		slog.ErrorContext(r.Context(), "error de servidor", "status", p.Status, "error", p)
	}
	enviar(w, p)
}

// Render es Write sin registrar el error: para quien ya lo registró (p. ej.
// el recover de httpx, que lo registra con el stack).
func Render(w http.ResponseWriter, r *http.Request, err error) {
	enviar(w, preparar(r, err))
}

func preparar(r *http.Request, err error) *Problem {
	p := From(err)
	if p.Status < 100 || p.Status > 599 {
		p = Internal(err)
	}
	if p.Instance == "" {
		c := *p
		c.Instance = r.URL.Path
		p = &c
	}
	if id := obs.RequestID(r.Context()); id != "" {
		p = p.With("request_id", id)
	}
	return p
}

func enviar(w http.ResponseWriter, p *Problem) {
	w.Header().Set("Content-Type", ContentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}
