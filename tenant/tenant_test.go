package tenant

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/sygns13/sisventas-v2-libs-go/obs"
)

func TestWithFrom(t *testing.T) {
	id := uuid.Must(uuid.NewV7())
	ctx := With(context.Background(), id)
	got, ok := From(ctx)
	if !ok || got != id {
		t.Fatalf("From = %v, %v", got, ok)
	}
	if obs.TenantID(ctx) != id.String() {
		t.Fatalf("obs.TenantID = %q", obs.TenantID(ctx))
	}
}

func TestFrom_SinTenant(t *testing.T) {
	if _, ok := From(context.Background()); ok {
		t.Fatal("ok sin tenant")
	}
	if _, ok := From(With(context.Background(), uuid.Nil)); ok {
		t.Fatal("ok con uuid.Nil")
	}
}
