// Package config carga la configuración de un servicio desde variables de
// entorno (12-factor), con valores por defecto y validación de obligatorias.
//
// Etiquetas soportadas en campos de struct:
//
//	env:"NOMBRE"       variable <PREFIX>_NOMBRE (o NOMBRE si prefix == "")
//	default:"valor"    valor por defecto (no usar para secretos)
//	required:"true"    error si falta y no hay default
//
// Tipos: string, bool, int*, uint*, float*, time.Duration y []string
// (separado por comas). Los structs anidados sin etiqueta env se recorren con
// el mismo prefijo. Campos sin etiqueta env y que no son struct se ignoran.
package config

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Error agrupa todas las variables faltantes o inválidas de una carga.
type Error struct {
	Missing []string // variables obligatorias sin valor
	Invalid []string // "VAR: motivo"
}

func (e *Error) Error() string {
	var parts []string
	if len(e.Missing) > 0 {
		parts = append(parts, "faltan variables: "+strings.Join(e.Missing, ", "))
	}
	if len(e.Invalid) > 0 {
		parts = append(parts, "variables inválidas: "+strings.Join(e.Invalid, "; "))
	}
	return "config: " + strings.Join(parts, "; ")
}

// Load crea un T y lo llena desde el entorno. T debe ser un struct.
func Load[T any](prefix string) (T, error) {
	return LoadFrom[T](prefix, os.LookupEnv)
}

// LoadFrom es Load con una función de búsqueda inyectable (pruebas).
func LoadFrom[T any](prefix string, lookup func(string) (string, bool)) (T, error) {
	var out T
	v := reflect.ValueOf(&out).Elem()
	if v.Kind() != reflect.Struct {
		return out, fmt.Errorf("config: T debe ser struct, es %s", v.Kind())
	}
	e := &Error{}
	fill(v, prefix, lookup, e)
	if len(e.Missing) > 0 || len(e.Invalid) > 0 {
		sort.Strings(e.Missing)
		return out, e
	}
	return out, nil
}

var durationType = reflect.TypeFor[time.Duration]()

func fill(v reflect.Value, prefix string, lookup func(string) (string, bool), e *Error) {
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		fv := v.Field(i)
		tag, hasTag := f.Tag.Lookup("env")
		if tag == "-" {
			continue
		}
		if !hasTag {
			if f.Type.Kind() == reflect.Struct {
				fill(fv, prefix, lookup, e)
			}
			continue
		}
		name := tag
		if prefix != "" {
			name = prefix + "_" + tag
		}
		raw, ok := lookup(name)
		if !ok || raw == "" {
			def, hasDef := f.Tag.Lookup("default")
			if !hasDef {
				if f.Tag.Get("required") == "true" {
					e.Missing = append(e.Missing, name)
				}
				continue
			}
			raw = def
		}
		if err := set(fv, raw); err != nil {
			e.Invalid = append(e.Invalid, name+": "+err.Error())
		}
	}
}

func set(fv reflect.Value, raw string) error {
	if fv.Type() == durationType {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return errors.New("duración inválida")
		}
		fv.SetInt(int64(d))
		return nil
	}
	switch fv.Kind() {
	case reflect.String:
		fv.SetString(raw)
	case reflect.Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return errors.New("booleano inválido")
		}
		fv.SetBool(b)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(raw, 10, fv.Type().Bits())
		if err != nil {
			return errors.New("entero inválido")
		}
		fv.SetInt(n)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, err := strconv.ParseUint(raw, 10, fv.Type().Bits())
		if err != nil {
			return errors.New("entero sin signo inválido")
		}
		fv.SetUint(n)
	case reflect.Float32, reflect.Float64:
		n, err := strconv.ParseFloat(raw, fv.Type().Bits())
		if err != nil {
			return errors.New("decimal inválido")
		}
		fv.SetFloat(n)
	case reflect.Slice:
		if fv.Type().Elem().Kind() != reflect.String {
			return fmt.Errorf("tipo no soportado %s", fv.Type())
		}
		var items []string
		for p := range strings.SplitSeq(raw, ",") {
			if p = strings.TrimSpace(p); p != "" {
				items = append(items, p)
			}
		}
		fv.Set(reflect.ValueOf(items))
	default:
		return fmt.Errorf("tipo no soportado %s", fv.Type())
	}
	return nil
}
