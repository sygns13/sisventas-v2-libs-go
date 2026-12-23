package peru

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// testdata: copia de contratos/catalogos/sunat-06; el SHA-256 es el de su
// manifiesto (catalogos.json). Si el catálogo cambia, se copian los dos.
const (
	archivoCatalogo = "testdata/tipos-documento-identidad.csv"
	sha256Catalogo  = "e4fc40235eb3a56d54c3c443852f34b6911b0b78a90b19752737d3a2c3ab5b0b"
)

func catalogo06(t testing.TB) map[string]Tipo {
	t.Helper()
	b, err := os.ReadFile(archivoCatalogo)
	if err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256(b); hex.EncodeToString(s[:]) != sha256Catalogo {
		t.Fatalf("%s no es la copia de contratos (sha256 %x)", archivoCatalogo, s)
	}
	filas, err := csv.NewReader(strings.NewReader(string(b))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	limite := func(s string) *int {
		if s == "" {
			return nil
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		return &n
	}
	tipos := map[string]Tipo{}
	for _, f := range filas[1:] {
		tipos[f[0]] = Tipo{Codigo: f[0], LongitudMin: limite(f[3]), LongitudMax: limite(f[4]), SoloDigitos: f[5] == "true"}
	}
	return tipos
}

func TestValidarDocumento(t *testing.T) {
	tipos := catalogo06(t)
	quince, dieciseis := strings.Repeat("9", 15), strings.Repeat("9", 16)
	casos := []struct {
		nombre, tipo, numero string
		err                  error
	}{
		{"DNI", "1", "12345678", nil},
		{"DNI vacío", "1", "", ErrVacio},
		{"DNI de 7 (candidato 24)", "1", "1234567", ErrLongitud},
		{"DNI con letra", "1", "1234567A", ErrNoNumerico},
		{"RUC", "6", "20131312955", nil},
		{"RUC vacío", "6", "", ErrVacio},
		{"RUC de 10", "6", "2013131295", ErrLongitud},
		{"RUC con prefijo 11", "6", "11131312955", ErrPrefijoRUC},
		{"RUC con dígito errado", "6", "20131312954", ErrDigitoVerificador},

		{"carné numérico", "4", "001234567", nil},
		{"carné alfanumérico de 12", "4", "CE0123456789", nil},
		{"carné de 13", "4", "CE01234567890", ErrLongitud},
		{"carné vacío", "4", "", ErrVacio},
		{"carné con guion", "4", "CE-123456", ErrCaracteres},
		{"pasaporte", "7", "AB1234567", nil},
		{"pasaporte de 13", "7", "AB12345678901", ErrLongitud},
		{"pasaporte con espacio", "7", "AB 123456", ErrCaracteres},
		{"pasaporte en minúsculas, sin normalizar", "7", "ab123456", ErrCaracteres},
		{"pasaporte con Ñ", "7", "Ñ1234567", ErrCaracteres},
		{"pasaporte con dígitos no ASCII", "7", "１２３", ErrCaracteres},

		{"no domiciliado", "0", "X123456", nil},
		{"no domiciliado: guion solo (Clientes varios)", "0", "-", ErrCaracteres},
		{"TIN con guion", "C", "12-3456789", nil},
		{"IN con barra y punto", "D", "12.345/67-8", nil},
		{"signo al inicio", "C", "-123456", ErrCaracteres},
		{"signo al final", "C", "123456-", ErrCaracteres},
		{"signo no admitido", "C", "12_3456", ErrCaracteres},
		{"control", "C", "12\x003456", ErrCaracteres},
		{"UTF-8 inválido", "C", "12\xff3456", ErrCaracteres},
	}
	// Tipos sin longitud en el catálogo: tope de SUNAT.
	for _, c := range []string{"0", "A", "B", "C", "D", "E", "F", "G", "H"} {
		casos = append(casos, []struct {
			nombre, tipo, numero string
			err                  error
		}{
			{c + " de 1", c, "7", nil},
			{c + " de 15", c, quince, nil},
			{c + " de 16", c, dieciseis, ErrLongitud},
			{c + " vacío", c, "", ErrVacio},
			{c + " con espacio", c, "12 34", ErrCaracteres},
		}...)
	}
	probados := map[string]bool{}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			tipo, ok := tipos[c.tipo]
			if !ok {
				t.Fatalf("tipo %q no está en el catálogo", c.tipo)
			}
			probados[c.tipo] = true
			if err := ValidarDocumento(tipo, c.numero); !errors.Is(err, c.err) {
				t.Fatalf("ValidarDocumento(%s, %q) = %v; quiero %v", c.tipo, c.numero, err, c.err)
			}
		})
	}
	if len(tipos) != 13 || len(probados) != len(tipos) {
		t.Fatalf("%d tipos en el catálogo y %d probados; quiero 13", len(tipos), len(probados))
	}
}

// Los límites y solo_digitos salen del catálogo, no del código.
func TestValidarDocumento_ReglasDelCatalogo(t *testing.T) {
	tres, veinte := 3, 20
	tipo := Tipo{Codigo: "Z", LongitudMin: &tres, LongitudMax: &veinte, SoloDigitos: true}
	for numero, quiero := range map[string]error{
		"12":                    ErrLongitud,
		"123":                   nil,
		strings.Repeat("1", 20): nil,
		strings.Repeat("1", 21): ErrLongitud,
		"12A":                   ErrNoNumerico,
		"1-2":                   ErrNoNumerico,
	} {
		if err := ValidarDocumento(tipo, numero); !errors.Is(err, quiero) {
			t.Fatalf("%q: %v; quiero %v", numero, err, quiero)
		}
	}
}

func TestNormalizar(t *testing.T) {
	for entrada, quiero := range map[string]string{
		"":                          "",
		"   ":                       "",
		" 12345678 ":                "12345678",
		"2013 1312955":              "20131312955",
		"\tab\u00a01234\u2003567\n": "AB1234567",
		"12-3456789":                "12-3456789",
		"20.131.312":                "20.131.312",
		// Solo ASCII a mayúsculas: ı y ſ no deben volverse I y S.
		"ñıſ1": "ñıſ1",
	} {
		if n := Normalizar(entrada); n != quiero {
			t.Fatalf("Normalizar(%q) = %q; quiero %q", entrada, n, quiero)
		}
	}
}

func FuzzNormalizar(f *testing.F) {
	for _, s := range []string{"", " 12345678 ", "ab\u00a01", "\xff a", "ñıſ", "a\u200bb"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n := Normalizar(s)
		if otra := Normalizar(n); otra != n {
			t.Fatalf("no es idempotente: %q → %q → %q", s, n, otra)
		}
		if i := strings.IndexFunc(n, func(r rune) bool { return unicode.IsSpace(r) || 'a' <= r && r <= 'z' }); i >= 0 {
			t.Fatalf("Normalizar(%q) = %q: espacio o minúscula en %d", s, n, i)
		}
	})
}

// Todo número aceptado cumple las reglas de su tipo y las de SUNAT (hasta 15
// caracteres, sin espacios), y normalizarlo no lo cambia.
func FuzzValidarDocumento(f *testing.F) {
	tipos := catalogo06(f)
	for codigo := range tipos {
		for _, n := range []string{"", "12345678", "20131312955", "AB1234567", "12-3456789", "-", "１２３", "\xff"} {
			f.Add(codigo, n)
		}
	}
	f.Fuzz(func(t *testing.T, codigo, numero string) {
		tipo, ok := tipos[codigo]
		if !ok || ValidarDocumento(tipo, numero) != nil {
			return
		}
		if numero == "" || len(numero) > LongitudMaxima || Normalizar(numero) != numero {
			t.Fatalf("tipo %s aceptó %q", codigo, numero)
		}
		if tipo.LongitudMin != nil && len(numero) < *tipo.LongitudMin || tipo.LongitudMax != nil && len(numero) > *tipo.LongitudMax {
			t.Fatalf("tipo %s aceptó %q fuera de la longitud del catálogo", codigo, numero)
		}
		admitidos := "0123456789"
		if !tipo.SoloDigitos {
			admitidos += "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
			if codigo != "4" && codigo != "7" {
				admitidos += "-/."
			}
		}
		if strings.Trim(numero, admitidos) != "" || strings.ContainsAny(numero[:1]+numero[len(numero)-1:], "-/.") {
			t.Fatalf("tipo %s aceptó %q", codigo, numero)
		}
		if codigo == "6" && ValidarRUC(numero) != nil {
			t.Fatalf("RUC inválido aceptado: %q", numero)
		}
	})
}

// Un RUC armado con su dígito verificador es válido; con cualquier otro dígito,
// se rechaza.
func FuzzValidarRUC(f *testing.F) {
	f.Add(uint32(13131295), uint8(3), uint8(1))
	f.Add(uint32(0), uint8(0), uint8(9))
	prefijos := []string{"10", "15", "17", "20"}
	f.Fuzz(func(t *testing.T, n uint32, p, salto uint8) {
		base := prefijos[int(p)%len(prefijos)] + pad8(int(n%100_000_000))
		dv := DigitoVerificadorRUC(base)
		if err := ValidarRUC(base + string(dv)); err != nil {
			t.Fatalf("%s%c: %v", base, dv, err)
		}
		otro := '0' + (dv-'0'+1+salto%9)%10
		if err := ValidarRUC(base + string(otro)); !errors.Is(err, ErrDigitoVerificador) {
			t.Fatalf("%s%c: %v; quiero ErrDigitoVerificador", base, otro, err)
		}
	})
}
