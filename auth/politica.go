package auth

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Politica es el mapa rol → permisos (requirements §5.1) y cuenta de
// servicio (azp) → permisos (R121) de un servicio. Se carga de un YAML
// embebido en el binario del servicio:
//
//	roles:
//	  empresa-owner: [catalogo:leer, catalogo:editar]
//	  vendedor: [catalogo:leer]
//	servicios:
//	  svc-ventas: [catalogo:leer]
//
// Una Politica nil no concede ningún permiso.
type Politica struct {
	roles     map[string][]string
	servicios map[string][]string
}

var (
	rePermiso = regexp.MustCompile(`^[a-z][a-z0-9-]*:[a-z][a-z0-9-]*$`)
	reNombre  = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
)

// ParsePolitica lee una política YAML. Rechaza claves desconocidas, nombres
// de rol o permiso mal formados y cuentas de servicio sin el prefijo svc-.
func ParsePolitica(b []byte) (*Politica, error) {
	var doc struct {
		Roles     map[string][]string `yaml:"roles"`
		Servicios map[string][]string `yaml:"servicios"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("auth: política: %w", err)
	}
	var errs []error
	p := &Politica{roles: map[string][]string{}, servicios: map[string][]string{}}
	cargar := func(destino, origen map[string][]string, servicio bool) {
		for nombre, perms := range origen {
			if !reNombre.MatchString(nombre) {
				errs = append(errs, fmt.Errorf("nombre %q mal formado", nombre))
				continue
			}
			if servicio && !strings.HasPrefix(nombre, PrefijoServicio) {
				errs = append(errs, fmt.Errorf("servicio %q sin el prefijo %s", nombre, PrefijoServicio))
				continue
			}
			for _, perm := range perms {
				if !rePermiso.MatchString(perm) {
					errs = append(errs, fmt.Errorf("%s: permiso %q mal formado (recurso:accion)", nombre, perm))
				}
			}
			destino[nombre] = ordenar(perms)
		}
	}
	cargar(p.roles, doc.Roles, false)
	cargar(p.servicios, doc.Servicios, true)
	if len(errs) > 0 {
		return nil, fmt.Errorf("auth: política: %w", errors.Join(errs...))
	}
	return p, nil
}

// CargarPolitica lee la política de fsys (p. ej. un embed.FS).
func CargarPolitica(fsys fs.FS, ruta string) (*Politica, error) {
	b, err := fs.ReadFile(fsys, ruta)
	if err != nil {
		return nil, fmt.Errorf("auth: política: %w", err)
	}
	return ParsePolitica(b)
}

// MustPolitica es CargarPolitica que entra en pánico si falla (para un YAML
// embebido: el error es de compilación del servicio, no de ejecución).
func MustPolitica(fsys fs.FS, ruta string) *Politica {
	p, err := CargarPolitica(fsys, ruta)
	if err != nil {
		panic(err)
	}
	return p
}

func (p *Politica) permisosRoles(roles []string) []string {
	if p == nil {
		return nil
	}
	var out []string
	for _, r := range roles {
		out = append(out, p.roles[r]...)
	}
	return ordenar(out)
}

func (p *Politica) permisosServicio(azp string) []string {
	if p == nil {
		return nil
	}
	return slices.Clone(p.servicios[azp])
}

func ordenar(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return slices.Compact(s)
}
