// Package peru valida documentos de identidad del Perú (03-organizacion T9;
// 05-clientes T2 lo amplía a todos los tipos del catálogo SUNAT 06).
//
// # RUC (11 dígitos)
//
// Formato: 11 dígitos; prefijo 10, 15, 17 o 20 (03 requirements H-ORG-02:
// 10 persona natural con DNI, 15 y 17 persona natural con otro documento o
// sin DNI, 20 persona jurídica); el último es el dígito verificador.
//
// Dígito verificador (módulo 11 con pesos):
//
//  1. Se multiplica cada uno de los 10 primeros dígitos, de izquierda a
//     derecha, por los pesos 5, 4, 3, 2, 7, 6, 5, 4, 3, 2.
//  2. Se suman los productos: s.
//  3. r = 11 − (s mod 11). Si r = 10, el dígito es 0; si r = 11, es 1; si
//     no, es r.
//  4. El RUC es válido si ese dígito es igual al undécimo.
//
// Fuentes (verificadas el 2026-12-19; SUNAT no publica una especificación
// técnica del algoritmo en sunat.gob.pe):
//   - Oracle Fusion Cloud Financials, "Tax Registration Number Validation":
//     Perú (pesos 5,4,3,2,7,6,5,4,3,2 de izquierda a derecha y módulo 11):
//     https://docs.oracle.com/en/cloud/saas/financials/25a/faitx/peru.html
//   - Casos r = 10 → 0 y r = 11 → 1: https://hacecuentas.com/pe/validar-ruc
//   - Comprobación contra RUC públicos de la consulta RUC de SUNAT (ver
//     peru_test.go): 20131312955 (SUNAT: s = 94, 94 mod 11 = 6, 11 − 6 = 5),
//     20100047218 (Banco de Crédito del Perú), 20100053455 (Interbank).
//
// El dígito verificador solo dice que el número está bien formado; si el
// contribuyente existe, está ACTIVO y HABIDO lo dice el padrón de SUNAT
// (05-clientes, P-CLI-01).
//
// # DNI (8 dígitos)
//
// 8 dígitos, sin dígito verificador dentro del número: el dígito o letra que
// el documento impreso muestra junto al número (p. ej. "12345678-9") no es
// parte del DNI y no se valida aquí.
package peru
