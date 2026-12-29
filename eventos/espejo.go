package eventos

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"

	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Notificacion declara cómo se refleja un evento en core NATS para las
// suscripciones GraphQL (13-graphql-lectura design §3): el subject
// ui.<tenant>.<contexto>.<Tipo>.<ID> y la entidad que el router pide al
// subgrafo dueño. Lleva solo identificadores: todo lo demás lo resuelve y
// autoriza ese subgrafo (R545).
type Notificacion struct {
	Tipo    string            // segmento del subject: resultado, firmado, estado, stock…
	ID      string            // campo de data que cierra el subject; no siempre es el agregado (R546)
	Entidad string            // __typename de la entidad federada
	Claves  map[string]string // campo del @key → campo de data
}

// EspejoUI: type del evento → su notificación. Los que no están no se reflejan.
type EspejoUI map[string]Notificacion

var (
	reSegmento = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
	reEntidad  = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*$`)
	reCampo    = regexp.MustCompile(`^[a-z][A-Za-z0-9]*$`)
)

// porSubject valida el espejo y lo indexa por subject NATS del evento.
func (e EspejoUI) porSubject() (map[string]Notificacion, error) {
	m := make(map[string]Notificacion, len(e))
	for tipo, n := range e {
		subj, err := SubjectNATS(tipo)
		if err != nil {
			return nil, fmt.Errorf("eventos: EspejoUI: %w", err)
		}
		valido := reSegmento.MatchString(n.Tipo) && reCampo.MatchString(n.ID) &&
			reEntidad.MatchString(n.Entidad) && len(n.Claves) > 0
		for clave, campo := range n.Claves {
			valido = valido && reCampo.MatchString(clave) && reCampo.MatchString(campo)
		}
		if !valido {
			return nil, fmt.Errorf("eventos: EspejoUI: notificación de %s no válida: %+v", tipo, n)
		}
		m[subj] = n
	}
	return m, nil
}

// mensaje arma el subject y el cuerpo que espera el router:
// {"__typename":"ResultadoVenta","id":"…"}.
func (n Notificacion) mensaje(sobreJSON []byte) (string, []byte, error) {
	var e Event
	if err := json.Unmarshal(sobreJSON, &e); err != nil {
		return "", nil, err
	}
	var data map[string]json.RawMessage
	if err := e.Decode(&data); err != nil {
		return "", nil, err
	}
	// Solo UUID: ni comodines en el subject ni datos personales en el cuerpo.
	campo := func(nombre string) (string, error) {
		var s string
		if err := json.Unmarshal(data[nombre], &s); err != nil {
			return "", fmt.Errorf("data.%s no es un UUID", nombre)
		}
		id, err := uuid.Parse(s)
		if err != nil {
			return "", fmt.Errorf("data.%s no es un UUID", nombre)
		}
		return id.String(), nil
	}
	id, err := campo(n.ID)
	if err != nil {
		return "", nil, err
	}
	cuerpo := map[string]string{"__typename": n.Entidad}
	for clave, c := range n.Claves {
		if cuerpo[clave], err = campo(c); err != nil {
			return "", nil, err
		}
	}
	b, err := json.Marshal(cuerpo)
	return "ui." + e.TenantID.String() + "." + contexto(e.Type) + "." + n.Tipo + "." + id, b, err
}

// notificar refleja en core NATS un evento que JetStream ya tiene. Sin
// reintento (R547): si falla, el evento sigue publicado y la pantalla consulta
// el estado por su cuenta.
func (r *relay) notificar(ctx context.Context, f filaOutbox) {
	n, ok := r.espejo[f.Subject]
	if !ok {
		return
	}
	subj, cuerpo, err := n.mensaje(f.Payload)
	if err == nil {
		err = r.js.Conn().PublishMsg(&nats.Msg{Subject: subj, Data: cuerpo})
	}
	resultado := "ok"
	if err != nil {
		resultado = "error"
		r.opt.Logger.WarnContext(ctx, "no se pudo notificar a la UI; el evento sí se publicó",
			slog.String("subject", f.Subject), slog.String("evento", f.ID.String()), slog.Any("error", err))
	}
	mNotificaciones.Add(ctx, 1, metric.WithAttributes(attribute.String("resultado", resultado)))
}
