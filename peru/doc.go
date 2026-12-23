// Package peru valida documentos de identidad del Perú: RUC y DNI
// (03-organizacion T9) y los demás tipos del catálogo SUNAT 06 (05-clientes T2).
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
//
// # Otros tipos del catálogo 06 (ValidarDocumento)
//
// Los límites de longitud y solo_digitos vienen de la fila del catálogo
// (contratos/catalogos/sunat-06, tabla tipos_documento_identidad), que pasa el
// llamador. SUNAT no define longitudes en el catálogo: son datos propios (R181).
//
//	Tipo                       Longitud  Caracteres
//	4 carnet de extranjería    1 a 12    A-Z 0-9
//	7 pasaporte                1 a 12    A-Z 0-9
//	0, A, B, C, D, E, F, G, H  1 a 15    A-Z 0-9 y, en el interior, - / .
//
// Fuente: SUNAT, reglas de validación de comprobantes electrónicos,
// AjustesValidacionesCPEv20261125.xlsx (copia en facturacion/docs/fuentes;
// verificado el 2026-12-22):
//   - Hoja "Factura2_0": fila 90 (tipo 6: 11 dígitos, error 2017), fila 95
//     (tipo 1: 8 dígitos, error 2801) y fila 94 (tipos 4, 7, 0, A, B, C, D, E y
//     G: hasta 15 caracteres cualesquiera sin espacios, error 2802).
//   - Hoja "Boleta2_0": filas 86, 90 y 91 (lo mismo, e incluye F; las de 1 y del
//     resto solo observan: 4207 y 4208).
//   - Hoja "Resumen Diario1_1": fila 45 (hasta 20 caracteres; se usa 15, el
//     menor de los tres).
//   - El tipo H está en el catálogo, pero esas filas no lo nombran: se le aplica
//     la misma regla (decisión propia).
//
// Lo que aquí es más estricto que SUNAT es decisión propia: 12 caracteres en 4 y
// 7 (R181), solo ASCII y solo los signos - / . en el interior (R369).
//
// "Sin documento" no es un código del catálogo 06: el cliente "Clientes varios"
// lleva tipo 0 y número "-", que ValidarDocumento rechaza a propósito; el
// servicio clientes lo crea sin validarlo (R370).
package peru
