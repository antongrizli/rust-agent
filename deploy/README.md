# Локальный деплой Jaeger для просмотра трейсов OpenTelemetry

Запуск контейнера Jaeger (OTLP/HTTP `:4318`, Web UI `:16686`):

```sh
sh deploy/up.sh
```

Отправка реальных HTTPS HTTP/2 и crash-трейсов от тихих `stripped`-бинарников
(без привилегий, через `LD_PRELOAD` + `span-export` OTLP):

```sh
sh deploy/demo.sh
```

После запуска откройте **http://localhost:16686** и выберите сервисы:
- `orders-api` и `inventory-client` — 13 распределённых HTTPS HTTP/2 трейсов
  (`CLIENT → SERVER`, 200 и 503 ошибки, без секретов).
- `payments-crash-demo` — 2 трейса, включая падение посреди запроса (`SIGABRT`,
  `error.type=process_crash`).

Остановка и удаление контейнера:

```sh
sh deploy/down.sh
```
