# CLAUDE.md — sisventas-v2/libs-go

Guía para Claude Code en este repo. Spec: [`../../.specs/01-plataforma/`](../../.specs/01-plataforma/) (requirements, design, tasks). Estructura de repos: ADR-018 (`../../.specs/adr/`).

## Qué es

Módulo Go compartido por los servicios v2.

## Comandos

- Pendiente (T4): `go test -race ./...`, `go test -run <Nombre> ./<paquete>`, `golangci-lint run`.
- `gitleaks detect` — escaneo de secretos.

## Arquitectura

- Pendiente: núcleo (T4: config, logging, OTel, errores RFC 9457), `datos` (T5: pgx, RLS, migraciones; ADR-005/012), `eventos` (T6: outbox, relay, consumidor idempotente; ADR-015), `auth` (02-identidad T5).

## Reglas de oro

- No modificar nada fuera de `sisventas-v2/`. El legado (`Angular-Frontend`, `Java-Backend`, `bd`) es solo lectura.
- Sin secretos en git: `.env`, certificados y llaves están en `.gitignore`; `gitleaks detect` debe salir limpio. No copiar secretos del legado.
- E/S no bloqueante, deadlines y cancelación (ADR-007). Multiempresa: tenant del token + RLS (ADR-005).
- Si una decisión no está en la spec o en una ADR aceptada: detenerse y preguntar.
- Rama principal `master`. Una tarea de `tasks.md` = una rama `tarea/<spec>-<Tn>` = un PR. Commits convencionales. Sin merge sin revisión del usuario.
- Al terminar una tarea: marcar la casilla en `.specs/<spec>/tasks.md`, actualizar `trazabilidad.md`/`preguntas.md` si corresponde y este archivo si cambian comandos o convenciones.
