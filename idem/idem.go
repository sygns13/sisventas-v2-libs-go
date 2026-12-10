// Package idem implementa el middleware Idempotency-Key para comandos REST
// (01-plataforma design §4, R83), según el borrador IETF
// draft-ietf-httpapi-idempotency-key-header: un reintento con la misma clave
// recibe la respuesta guardada sin volver a ejecutar el comando.
//
// La clave se guarda por tenant en la tabla idempotencia (RLS):
//   - falta la cabecera → 400;
//   - la clave ya se usó con otra petición (método, ruta o cuerpo) → 422;
//   - la petición original sigue en curso → 409;
//   - respuesta < 500 → se guarda (estado = código HTTP) y se repite con la
//     cabecera Idempotent-Replayed: true; si el cuerpo pasa de MaxRespuesta
//     se guarda sin cuerpo (estado y cabeceras, sin Content-Type; R88);
//   - 5xx, pánico o petición cancelada sin respuesta → se borra la reserva y
//     un reintento vuelve a ejecutar.
//
// La huella de la petición es SHA-256(método, ruta con query, cuerpo): una
// query distinta es otra petición (R90). La clave vence a las 24 h (TTL); el
// relay de eventos borra las vencidas (R84).
//
// La reserva y la respuesta van en transacciones aparte del efecto: si el
// proceso cae entre el COMMIT del comando y el guardado de la respuesta, la
// clave queda en curso (409) hasta vencer. Los efectos críticos deben ser
// además idempotentes por dominio (p. ej. emitir una venta ya emitida).
package idem

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sygns13/sisventas-v2-libs-go/datos"
	"github.com/sygns13/sisventas-v2-libs-go/problem"
	"github.com/sygns13/sisventas-v2-libs-go/tenant"
)

const (
	// Cabecera de la petición.
	Cabecera = "Idempotency-Key"
	// CabeceraRepetida marca una respuesta repetida desde lo guardado.
	CabeceraRepetida = "Idempotent-Replayed"

	// TTL es la vigencia de una clave (R83). La misma constante fija qué
	// claves borra el relay de eventos (R84).
	TTL = 24 * time.Hour

	enCurso       = 0
	maxLargoClave = 255
)

// Cabeceras de la respuesta que se guardan y se repiten.
var cabecerasGuardadas = []string{"Content-Type", "Content-Location", "Location", "ETag", "Last-Modified"}

// Opciones del middleware. Los valores cero toman el default.
type Opciones struct {
	MaxCuerpo    int64        // cuerpo de petición máximo (1 MiB) → 413
	MaxRespuesta int          // cuerpo de respuesta máximo que se guarda (1 MiB); si es mayor se guarda sin cuerpo
	Logger       *slog.Logger // nil = slog.Default()
}

func (o Opciones) conDefaults() Opciones {
	if o.MaxCuerpo <= 0 {
		o.MaxCuerpo = 1 << 20
	}
	if o.MaxRespuesta <= 0 {
		o.MaxRespuesta = 1 << 20
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return o
}

var errSinTenant = errors.New("idem: petición sin tenant (el middleware va después de auth)")

// Middleware exige Idempotency-Key en las rutas que envuelve. pool es el del
// rol <svc>_app; el tenant sale del contexto (auth), así que va después del
// middleware de autenticación.
func Middleware(pool *pgxpool.Pool, opt Opciones) func(http.Handler) http.Handler {
	opt = opt.conDefaults()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			clave, ok := leerClave(r.Header.Get(Cabecera))
			if !ok {
				problem.Write(w, r, problem.BadRequest("Falta la cabecera Idempotency-Key o no es válida."))
				return
			}
			if _, ok := tenant.From(r.Context()); !ok {
				problem.Write(w, r, problem.Internal(errSinTenant))
				return
			}
			cuerpo, err := io.ReadAll(http.MaxBytesReader(w, r.Body, opt.MaxCuerpo))
			if err != nil {
				var mbe *http.MaxBytesError
				if errors.As(err, &mbe) {
					problem.Write(w, r, problem.New(http.StatusRequestEntityTooLarge, "El cuerpo de la petición es demasiado grande."))
					return
				}
				problem.Write(w, r, problem.BadRequest("No se pudo leer el cuerpo de la petición."))
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(cuerpo))

			g := &guardia{pool: pool, opt: opt, clave: clave}
			previa, err := g.reservar(r.Context(), huella(r, cuerpo))
			if err != nil {
				problem.Write(w, r, err)
				return
			}
			if previa != nil {
				previa.repetir(w)
				return
			}
			g.ejecutar(w, r, next)
		})
	}
}

// leerClave acepta el valor tal cual o como sf-string ("…") del borrador.
func leerClave(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	if v == "" || len(v) > maxLargoClave {
		return "", false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return "", false
		}
	}
	return v, true
}

// huella identifica la petición: método, ruta con query y cuerpo.
func huella(r *http.Request, cuerpo []byte) []byte {
	h := sha256.New()
	h.Write([]byte(r.Method + "\n" + r.URL.RequestURI() + "\n"))
	h.Write(cuerpo)
	return h.Sum(nil)
}

type guardia struct {
	pool  *pgxpool.Pool
	opt   Opciones
	clave string
}

// guardada es una respuesta repetible.
type guardada struct {
	estado    int
	Cabeceras http.Header `json:"cabeceras,omitempty"`
	Cuerpo    []byte      `json:"cuerpo"` // base64 en el jsonb: se repite byte a byte
}

func (g guardada) repetir(w http.ResponseWriter) {
	for k, v := range g.Cabeceras {
		w.Header()[k] = v
	}
	w.Header().Set(CabeceraRepetida, "true")
	w.WriteHeader(g.estado)
	_, _ = w.Write(g.Cuerpo)
}

// reservar inserta la clave en curso. Si ya existía (y no venció) devuelve la
// respuesta guardada, o el error 409/422 que corresponda.
func (g *guardia) reservar(ctx context.Context, hash []byte) (*guardada, error) {
	tid, _ := tenant.From(ctx)
	var previa *guardada
	err := datos.InTenantTx(ctx, g.pool, func(tx pgx.Tx) error {
		var nueva bool
		err := tx.QueryRow(ctx, `INSERT INTO idempotencia AS i (tenant_id, clave, hash_req, respuesta, estado)
			VALUES ($1, $2, $3, '{}', 0)
			ON CONFLICT (tenant_id, clave) DO UPDATE
			   SET hash_req = EXCLUDED.hash_req, respuesta = '{}', estado = 0, creado_en = now()
			 WHERE i.creado_en < $4
			RETURNING true`, tid, g.clave, hash, time.Now().Add(-TTL)).Scan(&nueva)
		if err == nil {
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// Existe y está vigente.
		var hashPrevio, resp []byte
		var estado int
		if err := tx.QueryRow(ctx, `SELECT hash_req, estado, respuesta FROM idempotencia WHERE tenant_id = $1 AND clave = $2`,
			tid, g.clave).Scan(&hashPrevio, &estado, &resp); err != nil {
			return err
		}
		switch {
		case !bytes.Equal(hashPrevio, hash):
			return problem.New(http.StatusUnprocessableEntity, "La Idempotency-Key ya se usó con otra petición.")
		case estado == enCurso:
			return problem.Conflict("Hay una petición en curso con la misma Idempotency-Key.")
		}
		previa = &guardada{estado: estado}
		return json.Unmarshal(resp, previa)
	})
	if err != nil {
		return nil, err
	}
	return previa, nil
}

// ejecutar corre el handler capturando la respuesta y luego la guarda o
// libera la clave.
func (g *guardia) ejecutar(w http.ResponseWriter, r *http.Request, next http.Handler) {
	c := &captura{ResponseWriter: w, max: g.opt.MaxRespuesta}
	// Guardar o liberar aunque la petición se haya cancelado.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			g.liberar(ctx)
			panic(p)
		}
	}()
	next.ServeHTTP(c, r)

	switch {
	case c.estado == 0 && r.Context().Err() != nil, c.estado >= 500:
		g.liberar(ctx)
	default:
		if c.estado == 0 { // el handler no escribió: net/http responde 200 vacío
			c.fijar(http.StatusOK)
		}
		if c.excedida {
			// El comando ya se ejecutó: liberar la clave permitiría
			// repetirlo. Se guarda sin cuerpo (R88).
			g.opt.Logger.WarnContext(ctx, "respuesta demasiado grande para Idempotency-Key; se guarda sin cuerpo",
				slog.Int("max", g.opt.MaxRespuesta))
			c.cabeceras.Del("Content-Type")
		}
		g.guardar(ctx, c)
	}
}

func (g *guardia) guardar(ctx context.Context, c *captura) {
	resp, err := json.Marshal(guardada{Cabeceras: c.cabeceras, Cuerpo: c.cuerpo.Bytes()})
	if err == nil {
		err = datos.InTenantTx(ctx, g.pool, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE idempotencia SET estado = $3, respuesta = $4 WHERE tenant_id = $1 AND clave = $2`,
				tenantDe(ctx), g.clave, c.estado, json.RawMessage(resp))
			return err
		})
	}
	if err != nil {
		g.opt.Logger.ErrorContext(ctx, "no se pudo guardar la respuesta de Idempotency-Key; la clave queda en curso hasta vencer",
			slog.Any("error", err))
	}
}

func (g *guardia) liberar(ctx context.Context) {
	err := datos.InTenantTx(ctx, g.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM idempotencia WHERE tenant_id = $1 AND clave = $2 AND estado = 0`,
			tenantDe(ctx), g.clave)
		return err
	})
	if err != nil {
		g.opt.Logger.ErrorContext(ctx, "no se pudo liberar la Idempotency-Key; queda en curso hasta vencer",
			slog.Any("error", err))
	}
}

func tenantDe(ctx context.Context) uuid.UUID {
	id, _ := tenant.From(ctx)
	return id
}

// captura copia el estado, las cabeceras guardables y el cuerpo mientras
// escribe en el ResponseWriter original.
type captura struct {
	http.ResponseWriter
	estado    int
	cabeceras http.Header
	cuerpo    bytes.Buffer
	max       int
	excedida  bool
}

func (c *captura) fijar(estado int) {
	c.estado = estado
	c.cabeceras = http.Header{}
	for _, k := range cabecerasGuardadas {
		if v := c.Header().Values(k); len(v) > 0 {
			c.cabeceras[k] = append([]string(nil), v...)
		}
	}
}

func (c *captura) WriteHeader(estado int) {
	if c.estado == 0 && estado >= 200 {
		c.fijar(estado)
	}
	c.ResponseWriter.WriteHeader(estado)
}

func (c *captura) Write(b []byte) (int, error) {
	if c.estado == 0 {
		c.fijar(http.StatusOK)
	}
	if !c.excedida {
		if c.cuerpo.Len()+len(b) > c.max {
			c.excedida = true
			c.cuerpo.Reset()
		} else {
			c.cuerpo.Write(b)
		}
	}
	return c.ResponseWriter.Write(b)
}

// Unwrap permite http.ResponseController (Flush, deadlines).
func (c *captura) Unwrap() http.ResponseWriter { return c.ResponseWriter }
