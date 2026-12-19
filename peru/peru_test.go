package peru

import (
	"errors"
	"testing"
)

func TestValidarRUC(t *testing.T) {
	casos := []struct {
		nombre, ruc string
		err         error
	}{
		// RUC públicos (consulta RUC de SUNAT), cálculo a mano en doc.go.
		{"SUNAT", "20131312955", nil},
		{"BCP", "20100047218", nil},
		{"Interbank", "20100053455", nil},
		// Sintéticos con el caso de cada rama (s = suma ponderada).
		{"r=10 da 0 (s=12)", "20000000010", nil},
		{"r=11 da 1 (s=22)", "20000000061", nil},
		{"persona natural 10 (s=5, r=6)", "10000000006", nil},
		{"prefijo 15 (s=25, r=8)", "15000000008", nil},
		{"prefijo 17 (s=33, r=11 da 1)", "17000000001", nil},
		// Inválidos.
		{"vacío", "", ErrLongitud},
		{"10 dígitos", "2013131295", ErrLongitud},
		{"12 dígitos", "201313129550", ErrLongitud},
		{"con espacio", "2013131295 ", ErrNoNumerico},
		{"con letra", "2013131295A", ErrNoNumerico},
		{"con guion", "20-31312955", ErrNoNumerico},
		{"dígitos no ASCII", "２0131312955"[0:11], ErrNoNumerico},
		{"prefijo 11", "11131312955", ErrPrefijoRUC},
		{"prefijo 16", "16000000001", ErrPrefijoRUC},
		{"prefijo 00", "00000000000", ErrPrefijoRUC},
		{"dígito errado", "20131312954", ErrDigitoVerificador},
		{"dígitos transpuestos", "20131312595", ErrDigitoVerificador},
		{"r=10 con 10 como dígito", "20000000011", ErrDigitoVerificador},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			if err := ValidarRUC(c.ruc); !errors.Is(err, c.err) {
				t.Fatalf("ValidarRUC(%q) = %v; quiero %v", c.ruc, err, c.err)
			}
		})
	}
}

func TestDigitoVerificadorRUC(t *testing.T) {
	if d := DigitoVerificadorRUC("2013131295"); d != '5' {
		t.Fatalf("dígito = %q; quiero '5'", d)
	}
	for _, base := range []string{"", "201313129", "20131312955", "201313129x"} {
		if d := DigitoVerificadorRUC(base); d != 0 {
			t.Fatalf("DigitoVerificadorRUC(%q) = %q; quiero 0", base, d)
		}
	}
}

// Todo RUC con su dígito calculado es válido y cambiar el dígito lo invalida.
func TestValidarRUC_Propiedad(t *testing.T) {
	for _, pref := range []string{"10", "15", "17", "20"} {
		for n := 0; n < 100000; n += 7 {
			base := pref + pad8(n)
			ruc := base + string(DigitoVerificadorRUC(base))
			if err := ValidarRUC(ruc); err != nil {
				t.Fatalf("%s: %v", ruc, err)
			}
			otro := base + string('0'+(ruc[10]-'0'+1)%10)
			if err := ValidarRUC(otro); !errors.Is(err, ErrDigitoVerificador) {
				t.Fatalf("%s: %v; quiero ErrDigitoVerificador", otro, err)
			}
		}
	}
}

func pad8(n int) string {
	b := []byte("00000000")
	for i := 7; i >= 0 && n > 0; i-- {
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b)
}

func TestValidarDNI(t *testing.T) {
	casos := []struct {
		dni string
		err error
	}{
		{"12345678", nil},
		{"00000001", nil},
		{"", ErrLongitud},
		{"1234567", ErrLongitud},
		{"123456789", ErrLongitud},
		{"1234567A", ErrNoNumerico},
		{"1234 678", ErrNoNumerico},
	}
	for _, c := range casos {
		if err := ValidarDNI(c.dni); !errors.Is(err, c.err) {
			t.Fatalf("ValidarDNI(%q) = %v; quiero %v", c.dni, err, c.err)
		}
	}
}
