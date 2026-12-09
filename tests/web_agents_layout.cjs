// Real portal assets and Chromium, with only synthetic GET responses and no network.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium, expect } = require('playwright/test');

const origin = 'http://isec-fixture.invalid';
const serverVersion = fs.readFileSync(path.join(__dirname, '../Cargo.toml'), 'utf8')
  .match(/^version = "([^"]+)"$/m)[1];
const assets = new Map([
  ['/', ['index.html', 'text/html']],
  ['/app.js', ['app.js', 'application/javascript']],
  ['/style.css', ['style.css', 'text/css']],
].map(([url, [file, type]]) => [url, {
  contentType: type + '; charset=utf-8',
  body: fs.readFileSync(path.join(__dirname, '../web', file), 'utf8')
    .replaceAll('{{ISEC_VERSION}}', serverVersion),
}]));
const target = { version: '0.8.15', platform: 'linux', arch: 'x86_64', sha256: 'a'.repeat(64) };
const station = {
  id: 'fixture', label: 'Fixture Linux', platform: 'linux', arch: 'x86_64',
  approval: 'approved', agent_version: '0.8.14',
  managed_updater: { online: true, supervisor: 'configured', version: '0.8.14' },
};

(async () => {
  const browser = await chromium.launch({
    channel: 'chromium', // Bundled full Chromium, not the headless shell.
    headless: true,
    chromiumSandbox: true,
    timeout: 60000,
  });
  try {
    console.log('Full Chromium', browser.version(), chromium.executablePath());
    for (const width of [1280, 390]) {
      const page = await browser.newPage({ viewport: { width, height: 900 }, serviceWorkers: 'block' });
      page.setDefaultTimeout(15000);
      const unexpected = [], errors = [];
      page.on('pageerror', err => errors.push(err.message));
      let fleet = {
        bootstrap_ready: true, manifests: [target],
        devices: [{ ...station, eligible: true, target_manifest: target }],
      };
      await page.route('**/*', async route => {
        const request = route.request(), url = new URL(request.url());
        if (url.origin === origin && request.method() === 'GET') {
          if (assets.has(url.pathname)) return route.fulfill(assets.get(url.pathname));
          if (url.pathname === '/api/v1/admin/devices') return route.fulfill({ json: { devices: [], pending_jobs: 0 } });
          if (url.pathname === '/api/v1/admin/agents') return route.fulfill({ json: fleet });
        }
        unexpected.push(request.method() + ' ' + request.url());
        return route.abort();
      });

      await page.goto(origin);
      await expect(page.locator('#login .eyebrow')).toContainText(serverVersion);
      assert.notEqual(station.agent_version, serverVersion);
      await page.locator('#token').fill('synthetic-test-token-not-a-credential');
      await page.locator('#login-form button').click();
      await page.locator('#agents-tab').click();
      const view = page.locator('#agents-view');
      const row = view.locator('#agents-rows tr');
      const warning = view.locator('#agent-release-info');
      const approve = view.locator('#agents-approve');
      await expect(row).toContainText('Цель: 0.8.15 · linux / x86_64');
      await expect(row).toContainText('0.8.14');
      await expect(row).toContainText('Можно обновить');
      assert.equal(await warning.isHidden(), true);
      assert.equal(await warning.textContent(), '');
      assert.doesNotMatch(await view.textContent(), /Подписанный релиз|SHA-256/);
      assert.ok(!(await view.textContent()).includes(target.sha256));
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);

      await view.locator('#agents-search').fill('not-present');
      await expect(view.locator('#agents-empty')).toBeVisible();
      await view.locator('#agents-search').fill('linux');
      await view.locator('#agents-filter').selectOption('eligible');
      await expect(row).toHaveCount(1);
      await view.locator('#agents-select').click();
      await expect(row.getByRole('checkbox')).toBeChecked();
      await expect(approve).toBeEnabled();
      await view.locator('#agents-clear').click();
      await expect(approve).toBeDisabled();
      await view.locator('#agents-filter').selectOption('');
      await row.getByRole('checkbox').check();

      const refresh = view.locator('#refresh-agents');
      fleet = {
        bootstrap_ready: true, manifests: [],
        devices: [{ ...station, eligible: false, reason: 'not_published' }],
      };
      await refresh.click();
      await expect(row).toContainText('Релиз не опубликован');
      await expect(row).toContainText('На связи');
      await expect(row).toContainText(station.agent_version);
      await expect(row.getByRole('checkbox')).toBeDisabled();
      await expect(row.getByRole('checkbox')).not.toBeChecked();
      await expect(approve).toBeDisabled();
      await expect(view.locator('#agents-select')).toBeDisabled();
      await expect(row).not.toContainText('Цель:');
      await expect(warning).toBeHidden();

      fleet = { ...fleet, bootstrap_ready: false };
      await refresh.click();
      await expect(warning).toBeVisible();
      await expect(warning).toContainText('Публичный ключ для первоначального доверия не опубликован.');
      fleet = {
        bootstrap_ready: true, manifests: [target],
        devices: [{ ...station, eligible: true, target_manifest: target }],
      };
      await refresh.click();
      await expect(warning).toBeHidden();
      await expect(row).toContainText('Цель: 0.8.15 · linux / x86_64');
      await expect(row.getByRole('checkbox')).toBeEnabled();
      await expect(row.getByRole('checkbox')).not.toBeChecked();
      await expect(approve).toBeDisabled();
      assert.deepEqual(errors, []);
      assert.deepEqual(unexpected, []);
      await page.close();
      console.log('PASS width=' + width + ': compact view, filters, selection, missing release, bootstrap warning');
    }
  } finally {
    await browser.close();
  }
})().catch(err => { console.error(err); process.exitCode = 1; });
