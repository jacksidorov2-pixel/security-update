// n8n Code node: Run Once for Each Item.
// Enable only after the app has been built, signed and tested on corporate Macs.
const APP_URL = 'https://scripts.example.internal/ISEC-Security-Update-Center-0.1.0.zip';
const APP_SHA256 = ''; // Optional: SHA-256 of the exact signed ZIP.

if (APP_URL.includes('example.internal') || !/^https:\/\/[A-Za-z0-9.-]+(?::[0-9]+)?\/[A-Za-z0-9._/-]+$/.test(APP_URL)) {
  throw new Error('Configure the real corporate HTTPS APP_URL before deploying.');
}
if (APP_SHA256 !== '' && !/^[a-f0-9]{64}$/.test(APP_SHA256)) {
  throw new Error('Invalid APP_SHA256.');
}

const row = $json;
const groups = Array.isArray(row.softwareGroups) ? row.softwareGroups : [];
const critical = groups.reduce((sum,g) => sum + Number(g.criticalCount ?? 0), 0);
const high = groups.reduce((sum,g) => sum + Number(g.highCount ?? 0), 0);
const vulnerableSoftwareCount = groups.filter(g => Number(g.vulnerabilityCount ?? 0) > 0).length;
const webhook = 'https://example.invalid/webhook/CONFIGURE_LOCALLY';

const mainMessage = [
  ':exclamation: **На вашем Mac обнаружены уязвимости**', '',
  `**Устройство:** \`${row.hostname ?? 'не определено'}\``,
  `**ОС:** \`${row.cloudOs ?? 'macOS'}\``, '',
  `**Уязвимого ПО:** **${vulnerableSoftwareCount}**`,
  `:red_circle: Critical — **${critical}**`,
  `:large_orange_circle: High — **${high}**`, '',
  '### :shield: ISEC Security Update Center',
  ':warning: **Перед обновлением обязательно подключитесь к корпоративному VPN или находитесь в корпоративной офисной сети.**',
  'Сохраните открытые документы и подключите компьютер к питанию.', '',
  `[**Скачать центр обновления ISEC для macOS**](${APP_URL})`, '',
  '1. Распакуйте скачанный ZIP-архив.',
  '2. Запустите приложение **ISEC Security Update Center**.',
  '3. Следуйте указаниям в графическом интерфейсе. При необходимости macOS покажет системный запрос администратора.',
  '', 'Если доступных обновлений не найдено, приложение отправит результат проверки в ИБ без дополнительных вопросов.',
  'Не отключайтесь от корпоративной сети до завершения работы. Устранение уязвимостей проверяется повторной инвентаризацией.',
  ...(APP_SHA256 ? ['', `SHA-256 архива: \`${APP_SHA256}\``] : [])
].join('\n');

return {json: {...row, criticalCount: critical, highCount: high,
  criticalHighCount: critical + high, vulnerableSoftwareCount,
  appUrl: APP_URL, appSha256: APP_SHA256, updateCommand: '',
  webhookEnabled: true, webhook, mainMessage}};
