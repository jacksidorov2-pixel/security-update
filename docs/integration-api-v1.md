# Инфраскоп — read-only integration API v1

Версия API не зависит от версии сервера и фиксируется сегментом `/v1/`.
Первый выпуск предназначен для n8n, отчётности и безопасного polling. Он не
содержит методов изменения устройств, политик, заданий или обновлений.

## Включение

API выключен, пока не задан `ISEC_INTEGRATION_TOKEN_FILE`. Файл должен:

- быть обычным файлом, не symlink;
- содержать случайный токен длиной 32–512 символов без пробелов;
- не быть доступным другим пользователям;
- читаться пользователем службы `isec-update`.

Пример подготовки без передачи токена в аргументах процесса:

```bash
sudo install -d -o root -g isec-update -m 750 /etc/isec-update
umask 077
openssl rand -hex 32 | sudo tee /etc/isec-update/integration-token >/dev/null
sudo chown root:isec-update /etc/isec-update/integration-token
sudo chmod 640 /etc/isec-update/integration-token
```

Добавьте в systemd drop-in:

```ini
[Service]
Environment="ISEC_INTEGRATION_TOKEN_FILE=/etc/isec-update/integration-token"
```

Токен интеграции обязан отличаться от `ISEC_ADMIN_TOKEN`. Сервер прекращает
запуск при совпадении, неверных правах или некорректном файле.

Используйте только операторский HTTPS listener
`ISEC_PORTAL_HTTPS_LISTEN`. Не публикуйте локальный HTTP listener и не
передавайте токен в URL.

## Аутентификация

Во всех запросах:

```http
Authorization: Bearer <integration-token>
```

Администраторский токен не принимается. Интеграционный токен не принимается
маршрутами `/api/v1/admin/*`.

## Методы

### GET /api/v1/integrations/v1/summary

Текущий ограниченный снимок:

- версия схемы, сервера и wire protocol;
- число одобренных, доступных и инвентаризированных устройств;
- распределение по платформам и ролям;
- текущий воспроизводимый агрегат подтверждённых CVE и охвата.

Ответ не содержит package inventory, токены устройств или секреты.

### GET /api/v1/integrations/v1/events

Инкрементальная выгрузка аудита по возрастающему ID.

Параметры:

- `after_id` — последний успешно обработанный ID, по умолчанию 0;
- `limit` — 1–500, по умолчанию 100.

Ответ содержит `next_cursor`, `has_more` и `items`. Сохраняйте cursor
только после успешной обработки всей страницы. При `has_more=true`
запрашивайте следующую страницу сразу; иначе продолжайте по расписанию.
Повтор страницы безопасен для чтения, но получатель должен дедуплицировать
события по `id`.

### GET /api/v1/integrations/v1/openapi.json

Аутентифицированный OpenAPI 3.1 контракт текущей версии.

## n8n 2.x

1. Создайте credential типа Header Auth с именем
   `Authorization` и значением `Bearer <integration-token>`.
2. В HTTP Request используйте HTTPS URL портала. Не храните токен в Code node,
   query parameters или workflow JSON.
3. Для периодической обработки событий передавайте сохранённый `after_id`.
4. Ограничьте доступ к credential и execution data. Не включайте полный ответ в
   общие журналы без необходимости.
5. API только читает данные. Действия обновления и одобрения остаются в
   административной консоли.

Push-webhooks, управление подписками, отдельные scopes и экспорт устройств
будут следующими совместимыми этапами. Они не добавляются скрыто в v1.
