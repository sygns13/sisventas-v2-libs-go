package peru

import "errors"

// Errores de validación. Se distinguen con errors.Is para dar el mensaje al
// usuario.
var (
	// ErrLongitud: no tiene la cantidad de dígitos del documento.
	ErrLongitud = errors.New("peru: longitud inválida")
	// ErrNoNumerico: tiene caracteres que no son dígitos ASCII.
	ErrNoNumerico = errors.New("peru: solo se admiten dígitos")
	// ErrPrefijoRUC: el RUC no empieza con 10, 15, 17 o 20.
	ErrPrefijoRUC = errors.New("peru: prefijo de RUC inválido")
	// ErrDigitoVerificador: el undécimo dígito del RUC no coincide.
	ErrDigitoVerificador = errors.New("peru: dígito verificador inválido")
	// ErrVacio: ValidarDocumento sin número.
	ErrVacio = errors.New("peru: número de documento vacío")
	// ErrCaracteres: tiene caracteres que su tipo de documento no admite.
	ErrCaracteres = errors.New("peru: caracteres no admitidos")
)

// Longitudes de los documentos.
const (
	LongitudRUC = 11
	LongitudDNI = 8
)

// pesosRUC: pesos de los 10 primeros dígitos (doc.go).
var pesosRUC = [LongitudRUC - 1]int{5, 4, 3, 2, 7, 6, 5, 4, 3, 2}

// prefijosRUC admitidos (03 requirements H-ORG-02).
var prefijosRUC = map[string]bool{"10": true, "15": true, "17": true, "20": true}

// ValidarRUC devuelve nil si ruc tiene 11 dígitos, un prefijo admitido y el
// dígito verificador correcto. No recorta espacios: el llamador normaliza.
func ValidarRUC(ruc string) error {
	if len(ruc) != LongitudRUC {
		return ErrLongitud
	}
	if !soloDigitos(ruc) {
		return ErrNoNumerico
	}
	if !prefijosRUC[ruc[:2]] {
		return ErrPrefijoRUC
	}
	if DigitoVerificadorRUC(ruc[:LongitudRUC-1]) != ruc[LongitudRUC-1] {
		return ErrDigitoVerificador
	}
	return nil
}

// DigitoVerificadorRUC calcula el dígito verificador (como byte ASCII) de los
// 10 primeros dígitos de un RUC. Devuelve 0 si base no son 10 dígitos.
func DigitoVerificadorRUC(base string) byte {
	if len(base) != LongitudRUC-1 || !soloDigitos(base) {
		return 0
	}
	s := 0
	for i, p := range pesosRUC {
		s += int(base[i]-'0') * p
	}
	r := 11 - s%11
	switch r {
	case 10:
		r = 0
	case 11:
		r = 1
	}
	return byte('0' + r)
}

// ValidarDNI devuelve nil si dni tiene 8 dígitos (sin dígito verificador,
// doc.go).
func ValidarDNI(dni string) error {
	if len(dni) != LongitudDNI {
		return ErrLongitud
	}
	if !soloDigitos(dni) {
		return ErrNoNumerico
	}
	return nil
}

func soloDigitos(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}
