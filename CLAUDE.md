# CLAUDE.md — sisventas-v2/libs-go

Guía para Claude Code en este repo. Spec: [`../../.specs/01-plataforma/`](../../.specs/01-plataforma/) (requirements, design, tasks). Estructura de repos: ADR-018 (`../../.specs/adr/`).

## Qué es

Módulo Go compartido por los servicios v2.

## Comandos

Módulo `github.com/sygns13/sisventas-v2-libs-go`, Go 1.26.

- `go test ./...` — todas las pruebas. Una: `go test -run TestHandlerTimeout ./httpx`.
- `go vet ./...`, `gofmt -l .`
- `-race` (en Windows no hay gcc de 64 bits; se corre en contenedor):
  `docker run --rm -v "<ruta-libs-go>:/src:ro" -v sv-gomodcache:/go/pkg/mod -w /src -e GOFLAGS=-buildvcs=false golang:1.26 go test -race ./...`
  (en Git Bash anteponer `MSYS_NO_PATHCONV=1`).
- Lint (contenedor, mismo montaje): `golangci/golangci-lint:latest golangci-lint run ./...`
- Ejemplo: `go run ./examples/servidor` (`SV_HTTP_ADDR`, `SV_HTTP_HANDLER_TIMEOUT`, `SV_OTEL_ENDPOINT`, `SV_LOG_LEVEL`).
- `gitleaks detect` — escaneo de secretos.

## Arquitectura

- `config`: `Load[T](prefix)` lee struct desde entorno (`env`, `default`, `required`); junta faltantes/inválidas en `*config.Error`.
- `obs`: `Setup(ctx, svc)` (prefijo `SV`): OTel trazas/métricas/logs por OTLP gRPC (`SV_OTEL_ENDPOINT`; vacío = sin exportar), propagador W3C, `slog.Default` JSON a stdout (+ OTLP). `NewHandler` agrega `trace_id`, `span_id`, `request_id`, `tenant_id` del ctx y enmascara secretos y datos personales (email, DNI, RUC, teléfono, dirección…). `WithRequestID`/`WithTenantID`.
- `problem`: RFC 9457 (`application/problem+json`). `NotFound`, `Validation` (422 + `errors`), `Internal` (causa solo al log)… `problem.Write(w, r, err)` para cualquier error.
- `httpx`: `NewServer(cfg, routes)` sobre chi: `/health/live`, `/health/ready` (`Config.Checks`), otelhttp (span `MÉTODO /ruta`), `X-Request-Id`, deadline por petición (`HandlerTimeout` → 503), recover → 500, log de acceso con la ruta, no el path (499 si el cliente cancela). `HandlerTimeout` es cooperativo y se ajusta si es ≥ `WriteTimeout`. `Run`/`Serve` con apagado ordenado (vencido el plazo cancela handlers y cierra conexiones); `NewClient` propaga `traceparent`. Los handlers deben respetar `r.Context()`.
- Pendiente: `datos` (T5: pgx, RLS, migraciones; ADR-005/012), `eventos` (T6: outbox, relay, consumidor idempotente; ADR-015), `auth` (02-identidad T5).

## Reglas de oro

- No modificar nada fuera de `sisventas-v2/`. El legado (`Angular-Frontend`, `Java-Backend`, `bd`) es solo lectura.
- Sin secretos en git: `.env`, certificados y llaves están en `.gitignore`; `gitleaks detect` debe salir limpio. No copiar secretos del legado.
- E/S no bloqueante, deadlines y cancelación (ADR-007). Multiempresa: tenant del token + RLS (ADR-005).
- Si una decisión no está en la spec o en una ADR aceptada: detenerse y preguntar.
- Rama principal `master`. Una tarea de `tasks.md` = una rama `tarea/<spec>-<Tn>` = un PR. Commits convencionales. Sin merge sin revisión del usuario.
- Al terminar una tarea: marcar la casilla en `.specs/<spec>/tasks.md`, actualizar `trazabilidad.md`/`preguntas.md` si corresponde y este archivo si cambian comandos o convenciones.
