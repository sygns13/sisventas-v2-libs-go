package testkit_test

import (
	"testing"

	"github.com/sygns13/sisventas-v2-libs-go/testkit"
)

// El rol <nombre>_plataforma conecta, es BYPASSRLS, no es superusuario y no
// tiene DDL (igual que plataforma/postgres/init/20-roles-plataforma.sh).
func TestBDConPlataforma(t *testing.T) {
	bd := testkit.Postgres(t).BDConPlataforma(t)
	if bd.Plataforma == "" {
		t.Fatal("falta el DSN de plataforma")
	}
	p := testkit.Pool(t, bd.Plataforma)
	var bypass, super bool
	if err := p.QueryRow(t.Context(),
		"SELECT rolbypassrls, rolsuper FROM pg_roles WHERE rolname = current_user").Scan(&bypass, &super); err != nil {
		t.Fatal(err)
	}
	if !bypass || super {
		t.Fatalf("bypassrls=%v super=%v", bypass, super)
	}
	if _, err := p.Exec(t.Context(), "CREATE TABLE x (id int)"); err == nil {
		t.Fatal("el rol de plataforma no debe tener DDL")
	}
	if testkit.Postgres(t).BD(t).Plataforma != "" {
		t.Fatal("BD sin plataforma no debe traer DSN de plataforma")
	}
}
