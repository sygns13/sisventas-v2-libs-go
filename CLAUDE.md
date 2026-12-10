# CLAUDE.md — sisventas-v2/libs-go

Guía para Claude Code en este repo. Spec: [`../../.specs/01-plataforma/`](../../.specs/01-plataforma/) (requirements, design, tasks). Estructura de repos: ADR-018 (`../../.specs/adr/`).

## Qué es

Módulo Go compartido por los servicios v2.

## Comandos

Módulo `github.com/sygns13/sisventas-v2-libs-go`, Go 1.26.

- `go test ./...` — todas las pruebas; las de integración (`datos`, `eventos`, `idem`) levantan PostgreSQL y NATS con Testcontainers (requiere Docker). `go test -short ./...` las omite. Una: `go test -run TestHandlerTimeout ./httpx`; caos de NATS: `go test -run TestOutbox_NATSDetenido ./eventos`.
- `go vet ./...`, `gofmt -l .`
- `-race` (en Windows no hay gcc de 64 bits; se corre en contenedor, con el socket de Docker para Testcontainers):
  `docker run --rm -v "<ruta-libs-go>:/src:ro" -v sv-gomodcache:/go/pkg/mod -v /var/run/docker.sock:/var/run/docker.sock -e TESTCONTAINERS_HOST_OVERRIDE=host.docker.internal -w /src -e GOFLAGS=-buildvcs=false golang:1.26 go test -race ./...`
  (en Git Bash anteponer `MSYS_NO_PATHCONV=1`).
- Lint (contenedor, montaje de `/src` y `sv-gomodcache`): `golangci/golangci-lint:latest golangci-lint run ./...`
- Ejemplo: `go run ./examples/servidor` (`SV_HTTP_ADDR`, `SV_HTTP_HANDLER_TIMEOUT`, `SV_OTEL_ENDPOINT`, `SV_LOG_LEVEL`).
- `gitleaks detect` — escaneo de secretos.

## Arquitectura

- `config`: `Load[T](prefix)` lee struct desde entorno (`env`, `default`, `required`); junta faltantes/inválidas en `*config.Error`.
- `obs`: `Setup(ctx, svc)` (prefijo `SV`): OTel trazas/métricas/logs por OTLP gRPC (`SV_OTEL_ENDPOINT`; vacío = sin exportar), propagador W3C, `slog.Default` JSON a stdout (+ OTLP). `NewHandler` agrega `trace_id`, `span_id`, `request_id`, `tenant_id` del ctx y enmascara secretos y datos personales (email, DNI, RUC, teléfono, dirección…). `WithRequestID`/`WithTenantID`.
- `problem`: RFC 9457 (`application/problem+json`). `NotFound`, `Validation` (422 + `errors`), `Internal` (causa solo al log)… `problem.Write(w, r, err)` para cualquier error (registra los 500); `problem.Render` igual pero sin registrar (si ya se registró).
- `httpx`: `NewServer(cfg, routes)` sobre chi: `/health/live`, `/health/ready` (`Config.Checks`), otelhttp (span `MÉTODO /ruta`), `X-Request-Id`, deadline por petición (`HandlerTimeout` → 503), recover → 500, log de acceso con la ruta, no el path (499 si el cliente cancela). `HandlerTimeout` es cooperativo y se ajusta si es ≥ `WriteTimeout`. `Run`/`Serve` con apagado ordenado (vencido el plazo cancela handlers y cierra conexiones); `NewClient` propaga `traceparent`. Los handlers deben respetar `r.Context()`.
- `tenant`: `With(ctx, uuid)`/`From(ctx)`: tenant del principal (lo fija `auth`) o del evento (consumidores); `With` también lo pasa a los logs.
- `datos` (ADR-005, ADR-012): `Open(ctx, dsn)` pool pgx (timezone UTC, `connect_timeout` 5 s, spans `otelpgx` sin parámetros); `Check(pool)` para `/health/ready`; `InTenantTx(ctx, pool, fn)` fija `app.tenant_id` (`set_config(..., true)` = `SET LOCAL`) desde `tenant.From`; sin tenant → `ErrSinTenant`; rollback en error o pánico. `Migrate(ctx, dsnOwner, fsys)`: goose; primero las de plataforma embebidas (`datos/migraciones`: `00001` `outbox`, `inbox`, `idempotencia` con RLS, `GRANT` a `<db>_relay`, función `plataforma.habilitar_rls`; `00002` *trigger* `NOTIFY sv_outbox` y `DELETE` para la limpieza del relay), luego las del servicio (`fsys` sin subdirectorios), todo bajo un advisory lock (réplicas concurrentes migran en serie; respeta `ctx` al esperar). Historial en el esquema `plataforma` (sin acceso para `_app`). `EsCodigo(err, CodigoSinPrivilegio)`.
- Convención RLS: tabla de negocio con `tenant_id uuid NOT NULL`, clave única que incluya `tenant_id`, y en su migración `SELECT plataforma.habilitar_rls('tabla');` (ENABLE + FORCE + política `tenant` con `NULLIF(current_setting('app.tenant_id', true), '')::uuid`). Roles: pool de la app con `<svc>_app`, `Migrate` con `<svc>_owner`, relay con `<svc>_relay`.
- `eventos` (ADR-015, R79–R85): sobre CloudEvents 1.0 (`Event`, `Nuevo`; subject NATS derivado del `type`: `pe.sisventas.ventas.VentaConfirmada.v1` → `sv.ventas.venta_confirmada.v1`). `Enqueue(ctx, tx, e)` en la tx de `InTenantTx` (tenant, id UUIDv7, `correlationid`/`causationid` con `Actual(ctx)`, `traceparent`). `RunRelay(ctx, poolRelay, js, opt)`: LISTEN + sondeo 1 s, lotes `FOR UPDATE SKIP LOCKED`, `Nats-Msg-Id` = id, limpieza horaria; un subject sin stream se aparta `ReintentoSinStream` (30 s) sin frenar a los demás. `Consume(ctx, js, spec, h)`: durable pull creado por la lib; inbox + handler en una tx del tenant del evento; `Nak` con `BackOff`; DLQ `sv.dlq.<durable>` en el intento `MaxDeliver`, con `Permanente(err)`, sobre inválido o sin `tenantid`; si la DLQ falla en la última entrega, `sv.eventos.dlq{publicado=false}`. Durable nuevo: `DeliverAll` (R89). `Connect(nombre, cfg)` (prefijo `SV_NATS_*`; reconexión infinita, sin búfer) y `Check(nc)`. Usar una conexión NATS para el relay y otra para los consumidores (P-PLT-11). Métricas: `sv.outbox.publicados|errores{motivo}|latencia` (buckets en segundos), `sv.eventos.procesados|dlq{publicado}` (`dlq` se registra en 0, con `publicado` true y false, al iniciar cada consumidor, para que `increase()` de la alerta vea el primer evento; R101).
- `idem` (R83): `Middleware(poolApp, opt)` `Idempotency-Key` después de auth: falta → 400, otra petición → 422, en curso → 409, respuesta < 500 guardada y repetida (`Idempotent-Replayed: true`), respuesta > `MaxRespuesta` → guardada sin cuerpo (R88), 5xx/pánico/cancelada → libera; huella con query (R90); `idem.TTL` 24 h (también la usa la limpieza del relay).
- `testkit`: `Postgres(t)` contenedor compartido (`postgres:18.7-trixie`, o `SV_IMG_POSTGRES`); `.BD(t)` database nueva con roles `_owner`/`_app`/`_relay` como `plataforma/postgres/init/10-databases.sh`; `bd.Migrar(t, fsys)`, `Pool(t, dsn)`; `TenantA`/`TenantB`. `NATS(t)` compartido (`nats:2.15.3-alpine`, o `SV_IMG_NATS`), `.Conectar(t)`, `CrearStreams(t, js, ctx…)`; para caos, `IniciarNATS` propio con `Detener`/`Reanudar` y `Dialer()` (marca al puerto nuevo tras reanudar).
- Pendiente: `auth` (02-identidad T5; tokens de prueba en `testkit`).

## Reglas de oro

- No modificar nada fuera de `sisventas-v2/`. El legado (`Angular-Frontend`, `Java-Backend`, `bd`) es solo lectura.
- Sin secretos en git: `.env`, certificados y llaves están en `.gitignore`; `gitleaks detect` debe salir limpio. No copiar secretos del legado.
- E/S no bloqueante, deadlines y cancelación (ADR-007). Multiempresa: tenant del token + RLS (ADR-005).
- Si una decisión no está en la spec o en una ADR aceptada: detenerse y preguntar.
- Rama principal `master`. Una tarea de `tasks.md` = una rama `tarea/<spec>-<Tn>` = un PR. Commits convencionales. Sin merge sin revisión del usuario.
- Al terminar una tarea: marcar la casilla en `.specs/<spec>/tasks.md`, actualizar `trazabilidad.md`/`preguntas.md` si corresponde y este archivo si cambian comandos o convenciones.
