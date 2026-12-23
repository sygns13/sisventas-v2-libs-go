package auth

import "time"

// FijarRelojJWKS reemplaza el reloj de la caché de JWKS (límite de
// frecuencia); exp/nbf se siguen validando con la hora real.
func FijarRelojJWKS(v Verifier, ahora func() time.Time) {
	vv := v.(*verificador)
	vv.claves.mu.Lock()
	vv.claves.ahora = ahora
	vv.claves.mu.Unlock()
}

// FijarRelojTS reemplaza el reloj de la caché del TokenSource.
func FijarRelojTS(s *TokenSource, ahora func() time.Time) {
	s.mu.Lock()
	s.ahora = ahora
	s.mu.Unlock()
}

// FijarReloj reemplaza el reloj con el que se validan exp, nbf e iat.
func FijarReloj(v Verifier, ahora func() time.Time) { v.(*verificador).ahora = ahora }
