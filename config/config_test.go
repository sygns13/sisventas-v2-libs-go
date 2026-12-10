package config

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

type sub struct {
	Puerto int `env:"PUERTO" default:"8080"`
}

type cfgPrueba struct {
	DSN      string        `env:"DSN" required:"true"`
	Token    string        `env:"TOKEN" required:"true"`
	Entorno  string        `env:"ENV" default:"local"`
	Timeout  time.Duration `env:"TIMEOUT" default:"5s"`
	Debug    bool          `env:"DEBUG"`
	Hosts    []string      `env:"HOSTS"`
	Ignorado func()
	Interno  string `env:"-"`
	sub
	Sub sub
}

func mapa(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestLoad_Valores(t *testing.T) {
	c, err := LoadFrom[cfgPrueba]("SV", mapa(map[string]string{
		"SV_DSN": "postgres://x", "SV_TOKEN": "t", "SV_DEBUG": "true",
		"SV_HOSTS": " a, b ,,c", "SV_TIMEOUT": "250ms", "SV_PUERTO": "9000",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.DSN != "postgres://x" || c.Entorno != "local" || !c.Debug || c.Timeout != 250*time.Millisecond {
		t.Fatalf("valores inesperados: %+v", c)
	}
	if !reflect.DeepEqual(c.Hosts, []string{"a", "b", "c"}) {
		t.Fatalf("hosts: %v", c.Hosts)
	}
	if c.Sub.Puerto != 9000 {
		t.Fatalf("struct anidado: %d", c.Sub.Puerto)
	}
}

func TestLoad_FaltantesEInvalidas(t *testing.T) {
	_, err := LoadFrom[cfgPrueba]("SV", mapa(map[string]string{
		"SV_TIMEOUT": "nada", "SV_DEBUG": "quizas",
	}))
	var ce *Error
	if !errors.As(err, &ce) {
		t.Fatalf("se esperaba *Error, llegó %v", err)
	}
	if !reflect.DeepEqual(ce.Missing, []string{"SV_DSN", "SV_TOKEN"}) {
		t.Fatalf("faltantes: %v", ce.Missing)
	}
	if len(ce.Invalid) != 2 {
		t.Fatalf("inválidas: %v", ce.Invalid)
	}
}

func TestLoad_VacioCuentaComoFaltante(t *testing.T) {
	_, err := LoadFrom[cfgPrueba]("", mapa(map[string]string{"DSN": "", "TOKEN": "x"}))
	var ce *Error
	if !errors.As(err, &ce) || !reflect.DeepEqual(ce.Missing, []string{"DSN"}) {
		t.Fatalf("err = %v", err)
	}
}

func TestLoad_NoStruct(t *testing.T) {
	if _, err := Load[int]("X"); err == nil {
		t.Fatal("se esperaba error")
	}
}
