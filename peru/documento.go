package peru

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Códigos del catálogo SUNAT 06 con reglas propias.
const (
	TipoDNI               = "1"
	TipoCarnetExtranjeria = "4"
	TipoRUC               = "6"
	TipoPasaporte         = "7"
)

// LongitudMaxima se aplica a los tipos sin longitud máxima en el catálogo: lo
// que SUNAT admite como número de documento del adquirente (doc.go).
const LongitudMaxima = 15

// Tipo es la fila de tipos_documento_identidad (catálogo SUNAT 06). La pasa el
// llamador desde su BD: el catálogo no se copia aquí (05 requirements CLI-R2).
type Tipo struct {
	Codigo      string
	LongitudMin *int // nil: sin mínimo
	LongitudMax *int // nil: LongitudMaxima
	SoloDigitos bool
}

// Normalizar quita todos los espacios (también los interiores y los Unicode) y
// pasa a mayúsculas las letras ASCII. No quita guiones ni puntos, ni convierte
// otros caracteres: los rechaza ValidarDocumento.
func Normalizar(numero string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return -1
		case 'a' <= r && r <= 'z':
			return r - 'a' + 'A'
		}
		return r
	}, numero)
}

// ValidarDocumento devuelve nil si numero cumple el formato de su tipo: DNI y
// RUC con ValidarDNI y ValidarRUC; el resto, longitud y caracteres (doc.go).
// No normaliza: el llamador valida y guarda el resultado de Normalizar.
func ValidarDocumento(tipo Tipo, numero string) error {
	if numero == "" {
		return ErrVacio
	}
	switch tipo.Codigo {
	case TipoDNI:
		return ValidarDNI(numero)
	case TipoRUC:
		return ValidarRUC(numero)
	}
	maximo := LongitudMaxima
	if tipo.LongitudMax != nil {
		maximo = *tipo.LongitudMax
	}
	n := utf8.RuneCountInString(numero)
	if n > maximo || tipo.LongitudMin != nil && n < *tipo.LongitudMin {
		return ErrLongitud
	}
	if tipo.SoloDigitos {
		if !soloDigitos(numero) {
			return ErrNoNumerico
		}
		return nil
	}
	conSignos := tipo.Codigo != TipoCarnetExtranjeria && tipo.Codigo != TipoPasaporte
	for i := 0; i < len(numero); i++ {
		interior := i > 0 && i < len(numero)-1
		if !alfanumerico(numero[i]) && (!conSignos || !interior || !signo(numero[i])) {
			return ErrCaracteres
		}
	}
	return nil
}

func alfanumerico(c byte) bool {
	return '0' <= c && c <= '9' || 'A' <= c && c <= 'Z'
}

func signo(c byte) bool {
	return c == '-' || c == '/' || c == '.'
}
