// Package tenant guarda en el contexto la empresa (tenant) del principal o
// del evento que se está procesando (ADR-005).
//
// Lo fijan el middleware de auth (tenant del JWT validado, nunca de un
// parámetro del cliente) y los consumidores de eventos (atributo tenantid).
// Lo lee datos.InTenantTx para fijar app.tenant_id en la transacción.
package tenant

import (
	"context"

	"github.com/google/uuid"
	"github.com/sygns13/sisventas-v2-libs-go/obs"
)

type ctxKey struct{}

// With devuelve ctx con el tenant id. También lo agrega a los logs
// (obs.WithTenantID).
func With(ctx context.Context, id uuid.UUID) context.Context {
	ctx = context.WithValue(ctx, ctxKey{}, id)
	return obs.WithTenantID(ctx, id.String())
}

// From devuelve el tenant del contexto. ok es false si no hay tenant o si es
// uuid.Nil.
func From(ctx context.Context) (id uuid.UUID, ok bool) {
	id, _ = ctx.Value(ctxKey{}).(uuid.UUID)
	return id, id != uuid.Nil
}
