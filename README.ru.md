<div align="center">

# ● web2pc-mcp
### *Удалённый MCP-мост, локальный HUD подтверждений и Kill-Switch для веб-чатов*

[![Python](https://img.shields.io/badge/python-3.11%2B-18181b?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![MCP](https://img.shields.io/badge/MCP-streamable_http-18181b?style=for-the-badge)](https://modelcontextprotocol.io/)
[![Platforms](https://img.shields.io/badge/win%20%7C%20mac%20%7C%20linux-18181b?style=for-the-badge)](README.ru.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-18181b?style=for-the-badge)](LICENSE)

[English](README.md) · **Русский**

<br/>

<img src="assets/hud-preview.png" alt="web2pc-mcp HUD" width="880" />

</div>

---

Локальный Streamable HTTP MCP-сервер и десктопная консоль подтверждений в одном Python-пакете (без сборки фронтенда и внешних CDN). Даёт веб-чатам (`Claude.ai`, `ChatGPT`, `Logicc`, `Claude Code`, `Cursor`) доступ к файлам, терминалу, буферу обмена и локальным `stdio` MCP-серверам на твоём ПК за локальным HUD, песочницей путей и Kill-Switch.

## Что умеет

- **Движок подтверждений (`approval.py`)**: В режиме `write` (по умолчанию) чтение выполняется автоматически, а любая запись, правка, команда в шелле или удаление встаёт на паузу до твоего ответа: `Y` (разрешить один раз), `S` (разрешить на сессию для записи) или `N` (отклонить с комментарием). Команды шелла (`exec`) и удаление (`destructive`) всегда спрашивают подтверждение отдельно.
- **Локальный HUD (`hud/index.html`)**: Монохромная консоль на `http://127.0.0.1:8765/`. Получает запросы в реальном времени по `/ws/events`, показывает unified diff и команды, ведёт таймер автоотказа, шлёт звуковые и системные уведомления и имеет мгновенный **Kill-Switch** (`Shift+K`). Можно открыть `src/web2pc_mcp/hud/index.html?demo=1` без запуска сервера.
- **Встроенные инструменты ПК (`tools.py`)**: 14 кроссплатформенных инструментов с MCP `ToolAnnotations` (`readOnlyHint`, `destructiveHint`): `system_info`, `list_directory`, `read_file`, `find_files`, `search_text`, `get_clipboard`, `write_file`, `edit_file` (с превью diff), `delete_path`, `run_command`, `set_clipboard`, `open_target`, а также заметки воркспейса (`board_read`, `board_post`).
- **Менеджер туннелей (`tunnels.py`)**: Встроенный HTTPS-проброс через `localhost.run` (OpenSSH, отслеживание смены домена), `ngrok` (статический домен), `cloudflared` (`--protocol http2`) и `tailscale funnel`. Перезапускает упавший туннель и чисто завершает дочерние процессы (на Windows через Job Object).
- **Прокси `stdio` -> Remote MCP (`proxy.py`)**: Читает `mcp_config.json` (`mcpServers` или формат VS Code `servers`), запускает локальные `stdio` MCP-серверы и публикует их инструменты как `<server>__<tool>` через тот же HUD подтверждений.

## Установка и запуск

Требуется **Python 3.11+** (Windows, macOS или Linux).

```bash
# Установка через pipx или uv
pipx install git+https://github.com/an1zy/web2pc-mcp

# Запуск MCP-сервера, HUD и HTTPS-туннеля с ограничением на папку проекта
web2pc-mcp start --root ~/code/my-app
```

Из исходников:

```bash
git clone https://github.com/an1zy/web2pc-mcp.git
cd web2pc-mcp
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
web2pc-mcp start --root .
```

API-ключ (`secrets.token_urlsafe(32)`) генерируется один раз и сохраняется в `~/.web2pc-mcp/.env` (можно задать вручную через `WEB2PC_AUTH_TOKEN`).

### Подключение клиентов

- **Logicc**: **Organization -> Integrations -> Add custom integration** -> URL `https://<tunnel>/mcp` -> **Authentication: API Key** (`X-API-Key`, пустой префикс) -> **Connect** с ключом.
- **Claude.ai**: **Settings -> Connectors -> Add custom connector** -> вставить Secret URL (`https://<tunnel>/s/<key>/mcp`), поля OAuth оставить пустыми.
- **ChatGPT**: Включить **Developer mode** (**Settings -> Connectors -> Advanced**) -> **Create** с Secret URL без авторизации.
- **Claude Code**:
  ```bash
  claude mcp add --transport http web2pc https://<tunnel>/mcp --header "X-API-Key: <key>"
  ```
- **Cursor / VS Code**:
  ```json
  {
    "mcpServers": {
      "web2pc": { "url": "https://<tunnel>/mcp", "headers": { "X-API-Key": "<key>" } }
    }
  }
  ```

### Параметры CLI

```bash
web2pc-mcp start --root ~/code/app              # ограничить доступ к файлам выбранной папкой
web2pc-mcp start --approval all                 # спрашивать подтверждение даже на чтение
web2pc-mcp start --tunnel ngrok --domain x.app  # постоянный домен ngrok
web2pc-mcp start --tunnel cloudflare            # TryCloudflare (http2)
web2pc-mcp start --tunnel tailscale             # Tailscale Funnel
web2pc-mcp start --tunnel none                  # только localhost
web2pc-mcp start --proxy-config mcp_config.json # проксировать локальные stdio MCP-серверы
```

## Безопасность

- **Авторизация на `/mcp`**: проверка ключа в постоянное время через `X-API-Key`, `Authorization: Bearer` или `/s/<key>/mcp`. Без ключа отвечает только `/health`.
- **HUD доступен только с localhost**: `/`, `/api/*` и `/ws/events` отдают `403`, если в запросе есть заголовки прокси (`X-Forwarded-For`, `CF-Connecting-IP`, `Forwarded`) или нелокальный `Host`.
- **Защита от cross-origin**: браузерные запросы к HUD проверяются по `Origin` и `Sec-Fetch-Site: cross-site`, чтобы сторонние вкладки не могли дергать API управления.
- **Отказ по умолчанию**: без ответа запрос отклоняется по таймауту (`--timeout`, 120с). Для работы с проектами всегда указывай `--root`.

## Тесты

```bash
python -m pytest -v
```

Все 22 теста работают офлайн (фейковые бинарники туннелей, реальные локальные `stdio` MCP-процессы, проверки безопасности Starlette `TestClient`).

## Лицензия

MIT © 2026 [an1zy](https://github.com/an1zy)
