import type { Locator, Page } from '@playwright/test';

import { STORAGE_KEY } from './credential-views';
import { greyFills } from './design-rules';
import { expect, test } from './fixtures';
import { addVirtualAuthenticator } from './virtual-authenticator';

// The Advanced tab at /#advanced in Chromium, against Flask serving the
// export under the strict CSP: registrations answered by Chromium's virtual
// authenticator (a CTAP2 key on USB: the default request asks for a
// cross-platform one), from the form and from an edited JSON; and the saved
// credentials' drawer. What an earlier release stored is stored-records.spec.ts's.

const section = (page: Page) => page.getByRole('tabpanel', { name: 'Advanced Authentication' });
const editor = (page: Page) => section(page).getByRole('textbox', { name: 'JSON Editor (CredentialCreationOptions)' });
const dialog = (page: Page) => page.getByRole('dialog', { name: /Registration Details|Credential Details/ });

async function openPage(page: Page) {
  await page.goto('/#advanced');
  await expect(editor(page)).toHaveValue(/"publicKey"/);
}

async function request(page: Page) {
  return JSON.parse(await editor(page).inputValue());
}

async function register(page: Page) {
  await section(page).getByRole('button', { name: 'Create Credential' }).click();
  await expect(page.getByText(/^Advanced registration successful! Algorithm: /)).toBeVisible();
  await expect(page.getByRole('heading', { level: 2, name: 'Registration Details' })).toBeVisible();
  // The details take Escape from when they hold the focus, a moment after they show.
  await expect(dialog(page).and(page.locator(':focus-within'))).toBeVisible();
}

async function box(locator: Locator) {
  const found = await locator.boundingBox();
  if (!found) throw new Error('not laid out');
  return found;
}

test.describe('/#advanced', () => {
  test('registers from the form, keeps the credential, and opens its registration with the detail under it', async ({ page }) => {
    const authenticator = await addVirtualAuthenticator(page);
    await openPage(page);
    const name = await section(page).getByLabel('User Name').inputValue();

    await register(page);
    const [created] = await authenticator.credentials();
    expect(created.rpId).toBe('localhost');
    await expect(page).toHaveURL(/#advanced\/credential\/.+\/registration$/);
    // The registration opens on its attestation's findings, in words.
    const findings = page.getByRole('dialog').locator('[data-level="registration"] [data-section="Verification findings"]');
    await expect(findings.locator('[data-finding="attestation_root_not_found"] [lang="en"]')).toHaveText(
      'The metadata names no root certificate that issued this attestation\'s chain',
    );
    await expect(findings.locator('[data-severity="error"]')).toHaveCount(2);
    const panel = section(page).locator('[data-ceremony-result]');
    await expect(panel).toContainText('Last registration');
    await expect(panel).toContainText('Issued by this server for this ceremony. First use.');

    await page.getByRole('dialog').getByRole('button', { name: 'Back' }).click();
    await expect(page.getByRole('heading', { level: 2, name: 'Credential Details' })).toBeVisible();
    await expect(page.getByRole('dialog').getByRole('heading', { level: 3, name })).toBeVisible();
    await page.getByRole('dialog').getByRole('button', { name: 'Close credential details' }).click();
    await expect(page).toHaveURL(/#advanced$/);
    await expect(section(page).getByRole('button', { name: 'Saved Credentials 1' })).toBeVisible();
    // The fields drawn at random are drawn again.
    await expect(section(page).getByLabel('User Name')).not.toHaveValue(name);
  });

  test('opens a part of the response under the result in the Codec, decoded, and Back returns to it', async ({ page }) => {
    await addVirtualAuthenticator(page);
    await openPage(page);
    await register(page);
    await page.getByRole('dialog').getByRole('button', { name: 'Close credential details' }).click();

    const parts = section(page).getByRole('group', { name: 'Decode in Codec' });
    await expect(parts.getByRole('button')).toHaveText(['Response', 'Attestation object', 'Client data', 'Authenticator data']);
    await expect(section(page).locator('[data-ceremony-result]').getByRole('group')).toHaveCount(0);
    const attestationObject = parts.getByRole('button', { name: 'Attestation object' });
    await attestationObject.click();

    await expect(page).toHaveURL(/\/#codec$/);
    const decoding = page.getByRole('tabpanel', { name: 'Codec' }).locator('#codec-mode-panel-decode');
    await expect(decoding.getByRole('textbox', { name: 'Input to decode' })).toHaveValue(/^o2Nm/);
    await expect(decoding.getByRole('region', { name: 'Codec Output' }).locator('[data-role="outcome"]')).toHaveText('Success✓');

    await page.goBack();
    await expect(page).toHaveURL(/\/#advanced$/);
    await expect(attestationObject).toBeFocused();
  });

  test('registers from an edited JSON: the form follows the edit, and the request sent is the edit', async ({ page }) => {
    await addVirtualAuthenticator(page);
    await openPage(page);
    const edited = await request(page);
    edited.publicKey.pubKeyCredParams = [{ type: 'public-key', alg: -7 }];
    await editor(page).fill(JSON.stringify(edited, null, 2));

    await expect(section(page).getByRole('button', { name: 'ES256', exact: true })).toHaveAttribute('aria-pressed', 'true');
    await expect(section(page).getByRole('button', { name: 'EdDSA', exact: true })).toHaveAttribute('aria-pressed', 'false');
    const begin = page.waitForRequest((sent) => sent.url().endsWith('/api/advanced/register/begin'));
    await section(page).getByRole('button', { name: 'Create Credential' }).click();
    expect(JSON.parse((await begin).postData()!).publicKey.pubKeyCredParams).toEqual([{ type: 'public-key', alg: -7 }]);
    await expect(page.getByText(/^Advanced registration successful! Algorithm: ES256/)).toBeVisible();
  });

  test('says where an edit stops being JSON, keeps the form, and refuses to send it', async ({ page }) => {
    await addVirtualAuthenticator(page);
    await openPage(page);
    const before = await section(page).getByLabel('Attestation', { exact: true }).inputValue();
    await editor(page).fill('{\n  "publicKey": {\n    "attestation": "none",\n  }\n}');

    await expect(section(page).getByRole('alert')).toContainText('JSON validation failed:');
    await expect(section(page).locator('[data-location]')).toHaveText('Line 4, column 3');
    await expect(section(page).getByLabel('Attestation', { exact: true })).toHaveValue(before);
    let asked = false;
    page.on('request', (sent) => {
      if (sent.url().includes('/api/advanced/register/')) asked = true;
    });
    await section(page).getByRole('button', { name: 'Create Credential' }).click();
    await expect(section(page).locator('[data-role="failure"]')).toContainText('Credential registration failed:');
    expect(asked).toBe(false);
  });

  test('lists the attestation\'s findings in words under the result, in English or 中文', async ({ page }) => {
    await addVirtualAuthenticator(page);
    await openPage(page);
    await register(page);
    await expect(page.locator('[data-toast-viewport] [data-tone="warning"]')).toContainText(
      'See Verification findings for its errors.',
    );
    await page.getByRole('dialog').getByRole('button', { name: 'Close credential details' }).click();

    // The virtual authenticator's attestation names no root the fixture metadata knows.
    const panel = section(page).locator('[data-ceremony-result]');
    await expect(panel).toHaveAttribute('data-verdict', 'warning');
    const findings = panel.locator('[data-findings]');
    await expect(findings).toContainText('Verification findings');
    await expect(findings.locator('[data-severity="error"]')).toHaveCount(2);
    const root = findings.locator('[data-finding="attestation_root_not_found"]');
    const entry = findings.locator('[data-finding="metadata_entry_missing"]');
    await expect(root.locator('[lang="en"]')).toHaveText('The metadata names no root certificate that issued this attestation\'s chain');
    await expect(entry.locator('[lang="en"]')).toHaveText('The metadata has no entry for this authenticator');
    await expect(entry).toContainText('Error');

    await findings.getByRole('button', { name: 'ENG, show in Chinese' }).click();
    await expect(entry.locator('[lang="zh"]')).toBeVisible();
    await expect(entry.locator('[lang="zh"]')).toHaveText('元数据中没有该认证器的条目');
    await expect(entry.locator('[lang="en"]')).toBeHidden();
  });

  test('lists the findings after their chunk failed to load ahead', async ({ page, watch }) => {
    // The network drops the findings' chunk while the page loads it ahead, and is
    // back before a registration has findings to show.
    watch.allow(/net::ERR_FAILED/);
    let down = true;
    let aborted = 0;
    await page.route(/\/_next\/static\/chunks\/attestation-findings\.[^/]*\.js$/, async (route) => {
      if (!down) return route.continue();
      aborted += 1;
      return route.abort();
    });
    await addVirtualAuthenticator(page);
    await openPage(page);
    await expect.poll(() => aborted).toBeGreaterThan(0);
    down = false;

    await register(page);
    await page.getByRole('dialog').getByRole('button', { name: 'Close credential details' }).click();
    await expect(section(page).locator('[data-ceremony-result] [data-finding="metadata_entry_missing"]')).toBeVisible();
  });

  test('says in place when this browser could not keep the credential, and opens nothing', async ({ page }) => {
    // The browser refuses the saved credentials' write, as it does when its storage is full.
    await page.addInitScript((key) => {
      const setItem = Storage.prototype.setItem;
      Storage.prototype.setItem = function (name: string, value: string) {
        if (name === key) throw new DOMException('The quota has been exceeded.', 'QuotaExceededError');
        return setItem.call(this, name, value);
      };
    }, STORAGE_KEY);
    await addVirtualAuthenticator(page);
    await openPage(page);
    await section(page).getByRole('button', { name: 'Create Credential' }).click();

    await expect(page.locator('[data-toast-viewport] [data-tone="warning"]')).toContainText(
      'See Verification findings for its errors. This browser could not keep the credential.',
    );
    const panel = section(page).locator('[data-ceremony-result]');
    await expect(panel.locator('[data-row="This browser"]')).toHaveText(
      'This browser could not keep the credential: its storage is full or blocked. The credential exists on the authenticator and on the server, but this browser will not list it.',
    );
    await expect(panel.locator('[data-finding="metadata_entry_missing"]')).toBeVisible();
    await expect(page).toHaveURL(/#advanced$/);
    await expect(section(page).getByRole('button', { name: 'Saved Credentials 0' })).toBeVisible();
  });

  test('lists the saved credentials in a drawer, and opens a credential\'s details over it', async ({ page }) => {
    await addVirtualAuthenticator(page);
    await openPage(page);
    const name = await section(page).getByLabel('User Name').inputValue();
    await register(page);
    await page.getByRole('dialog').getByRole('button', { name: 'Close credential details' }).click();

    await section(page).getByRole('button', { name: 'Saved Credentials 1' }).click();
    const drawer = page.getByRole('dialog', { name: 'Saved Credentials' });
    await expect(drawer).toBeVisible();
    await drawer.getByRole('button', { name, exact: true }).click();
    await expect(page.getByRole('heading', { level: 2, name: 'Credential Details' })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByRole('heading', { level: 2, name: 'Credential Details' })).toHaveCount(0);
    await expect(drawer).toBeVisible();
    await expect(drawer.getByRole('button', { name, exact: true })).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
  });

  for (const [width, height] of [
    [1440, 900],
    [1024, 900],
    [375, 812],
  ] as const) {
    test(`fits ${width} px: no sideways scroll, no grey fill, the editor ${width >= 1280 ? 'beside' : 'below'} the form`, async ({ page }) => {
      await page.setViewportSize({ width, height });
      await openPage(page);

      expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0);
      expect(await greyFills(page, '#nav-panel-advanced')).toEqual([]);
      const form = await box(section(page).locator('[data-registration-form]'));
      const json = await box(section(page).locator('#advanced-ceremony-panel-registration [data-json-editor]'));
      if (width >= 1280) expect(json.x).toBeGreaterThanOrEqual(form.x + form.width);
      else expect(json.y).toBeGreaterThanOrEqual(form.y + form.height);

      await section(page).getByRole('button', { name: /^Saved Credentials/ }).click();
      const drawer = page.getByRole('dialog', { name: 'Saved Credentials' });
      await expect(drawer).toBeVisible();
      expect(await greyFills(page, '[data-overlay="drawer"]')).toEqual([]);
    });
  }

  test('keeps what an edit typed through a form change: rp.id and a timeout of 0', async ({ page }) => {
    await openPage(page);
    const edited = await request(page);
    edited.publicKey.rp.id = 'example.com';
    edited.publicKey.timeout = 0;
    await editor(page).fill(JSON.stringify(edited, null, 2));

    await section(page).getByRole('switch', { name: 'credProps' }).click();

    const followed = await request(page);
    expect(followed.publicKey.extensions).not.toHaveProperty('credProps');
    expect([followed.publicKey.rp.id, followed.publicKey.timeout]).toEqual(['example.com', 0]);
  });
});

// The Authentication segment: authentications answered by the same virtual
// authenticator, of credentials registered in either UI.
const authentication = (page: Page) => page.locator('#advanced-ceremony-panel-authentication');
const authEditor = (page: Page) => section(page).getByRole('textbox', { name: 'JSON Editor (CredentialRequestOptions)' });
const result = (page: Page) => section(page).locator('[data-ceremony-result]');

async function toAuthentication(page: Page) {
  await section(page).getByRole('tab', { name: 'Authentication' }).click();
  await expect(authEditor(page)).toHaveValue(/"publicKey"/);
}

/** Registers in #advanced and closes the details the registration opens; gives the saved record. */
async function registerPasskey(page: Page) {
  await openPage(page);
  await register(page);
  await page.keyboard.press('Escape');
  await expect(page).toHaveURL(/#advanced$/);
  const records = await page.evaluate((key) => JSON.parse(window.localStorage.getItem(key) ?? '[]'), STORAGE_KEY);
  return records.at(-1) as { credentialIdHex: string; userName: string; signCount?: number };
}

test.describe('/#advanced authentication', () => {
  test('authenticates from the form: the counter and the challenge, the counter kept, the row tinted', async ({ page }) => {
    await addVirtualAuthenticator(page);
    await registerPasskey(page);
    await toAuthentication(page);

    await section(page).getByRole('button', { name: 'Assert Credential' }).click();

    await expect(page.getByText('Advanced authentication successful!')).toBeVisible();
    await expect(result(page)).toContainText('Last authentication');
    await expect(result(page).locator('[data-row="Signature counter"]')).toContainText('Higher than the last counter the server saw');
    await expect(result(page).locator('[data-row="Challenge"]')).toContainText('Issued by this server for this ceremony. First use.');
    await expect(page.locator('#nav-panel-simple li[data-flash="success"]')).toHaveCount(1);
    const [record] = await page.evaluate((key) => JSON.parse(window.localStorage.getItem(key) ?? '[]'), STORAGE_KEY);
    expect(record.signCount).toBeGreaterThan(0);
    await expect(page.getByRole('dialog')).toHaveCount(0);
  });

  test('says the userHandle of a discoverable credential is the one the saved credential keeps', async ({ page }) => {
    await addVirtualAuthenticator(page);
    await openPage(page);
    await page.locator('#advanced-ceremony-panel-registration').getByLabel('Resident Key', { exact: true }).selectOption('required');
    await register(page);
    await page.keyboard.press('Escape');
    await expect(page).toHaveURL(/#advanced$/);
    await toAuthentication(page);

    await section(page).getByRole('button', { name: 'Assert Credential' }).click();

    await expect(page.getByText('Advanced authentication successful!')).toBeVisible();
    await expect(result(page).locator('[data-row="User handle"]')).toContainText('match The same as the saved credential\'s.');
    await expect(result(page)).not.toHaveAttribute('data-verdict', 'warning');
  });

  test('authenticates with a credential the Simple tab registered, and the Simple tab then signs in with it', async ({ page }) => {
    await addVirtualAuthenticator(page);
    await page.goto('/#simple');
    const simple = page.getByRole('tabpanel', { name: 'Simple Authentication' });
    await simple.getByRole('textbox', { name: 'Username' }).fill('simple-in-advanced');
    await simple.getByRole('button', { name: 'Register Passkey' }).click();
    await expect(page.getByText(/^Registration successful! Algorithm: /)).toBeVisible();

    const sections = page.getByRole('tablist', { name: 'Sections' });
    await sections.getByRole('tab', { name: 'Advanced Authentication' }).click();
    await toAuthentication(page);
    await expect(authentication(page).getByLabel('Allow Credentials', { exact: true }).locator('option').filter({ hasText: 'simple-in-advanced' })).toHaveCount(1);
    await section(page).getByRole('button', { name: 'Assert Credential' }).click();
    await expect(page.getByText('Advanced authentication successful!')).toBeVisible();
    await expect(result(page).locator('[data-row="Signature counter"]')).toContainText('Higher than the last counter the server saw');

    // The server's own record of it lags; the counter this browser kept carries the Advanced one.
    await sections.getByRole('tab', { name: 'Simple Authentication' }).click();
    await simple.getByRole('button', { name: 'Authenticate', exact: true }).click();
    await expect(page.getByText('Authentication successful! You have been verified.')).toBeVisible();
    await expect(simple.locator('[data-ceremony-result]')).toContainText('Higher than the last counter the server saw for this credential, as it should be.');
  });

  test('authenticates from an edited JSON: the form follows the edit, and the request sent is the edit', async ({ page }) => {
    await addVirtualAuthenticator(page);
    await registerPasskey(page);
    await toAuthentication(page);
    const edited = JSON.parse(await authEditor(page).inputValue());
    edited.publicKey.userVerification = 'discouraged';
    edited.publicKey.allowCredentials = [{ ...edited.publicKey.allowCredentials[0], transports: ['usb'] }];
    await authEditor(page).fill(JSON.stringify(edited, null, 2));
    await expect(authentication(page).getByLabel('User Verification', { exact: true })).toHaveValue('discouraged');

    const begin = page.waitForRequest('**/api/advanced/authenticate/begin');
    await section(page).getByRole('button', { name: 'Assert Credential' }).click();

    expect((await begin).postDataJSON().publicKey).toEqual(edited.publicKey);
    await expect(page.getByText('Advanced authentication successful!')).toBeVisible();
  });

  test('asks the browser for a fake credential ID beside the saved one, and for a fake alone, which nothing answers', async ({ page }) => {
    // The IDs each navigator.credentials.get() asks for, in hex.
    await page.addInitScript(() => {
      const asked: string[][] = [];
      Object.assign(window, { asked });
      const get = CredentialsContainer.prototype.get;
      CredentialsContainer.prototype.get = function (options) {
        const hex = (id: BufferSource) => Array.from(new Uint8Array(id as ArrayBuffer), (byte) => byte.toString(16).padStart(2, '0')).join('');
        asked.push((options?.publicKey?.allowCredentials ?? []).map(({ id }) => hex(id)));
        return get.call(this, options);
      };
    });
    const asked = () => page.evaluate(() => (window as unknown as { asked: string[][] }).asked.at(-1));
    await addVirtualAuthenticator(page);
    const { credentialIdHex } = await registerPasskey(page);
    await toAuthentication(page);
    await authentication(page).getByRole('button', { name: 'Generate fake credential ID' }).click();
    const fake = JSON.parse(await authEditor(page).inputValue()).publicKey.allowCredentials[1].id.$hex;

    await section(page).getByRole('button', { name: 'Assert Credential' }).click();
    await expect(page.getByText('Advanced authentication successful!')).toBeVisible();
    expect(await asked()).toEqual([credentialIdHex, fake]);

    await authentication(page).getByLabel('Allow Credentials', { exact: true }).selectOption('empty');
    await section(page).getByRole('button', { name: 'Assert Credential' }).click();
    await expect(section(page).locator('[data-role="failure"]')).toHaveText(/^Advanced authentication failed: /);
    expect(await asked()).toEqual([fake]);
  });

  test('says in place why the server refused an authentication, with the result, and tints the credential', async ({ page, watch }) => {
    // The refused complete's own status.
    watch.allow(/status of 400/);
    await addVirtualAuthenticator(page);
    await registerPasskey(page);
    await toAuthentication(page);
    // The authenticator signed the client data's SHA-256 hash: SHA-512 does not verify.
    await authentication(page).getByLabel('Hash Algorithm', { exact: true }).selectOption('SHA-512');

    await section(page).getByRole('button', { name: 'Assert Credential' }).click();

    await expect(section(page).locator('[data-role="failure"]')).toHaveText(/^Advanced authentication failed: /);
    await expect(result(page)).toContainText('Last authentication');
    await expect(result(page).locator('[data-row="Challenge"]')).toContainText('Issued by this server for this ceremony.');
    await expect(page.locator('#nav-panel-simple li[data-flash="failure"]')).toHaveCount(1);
  });

  for (const [width, height] of [
    [1440, 900],
    [1024, 900],
    [375, 812],
  ] as const) {
    test(`fits ${width} px: no sideways scroll, no grey fill, the editor ${width >= 1280 ? 'beside' : 'below'} the form`, async ({ page }) => {
      await page.setViewportSize({ width, height });
      await openPage(page);
      await toAuthentication(page);

      expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0);
      expect(await greyFills(page, '#nav-panel-advanced')).toEqual([]);
      const form = await box(authentication(page).locator('[data-authentication-form]'));
      const json = await box(authentication(page).locator('[data-json-editor]'));
      if (width >= 1280) expect(json.x).toBeGreaterThanOrEqual(form.x + form.width);
      else expect(json.y).toBeGreaterThanOrEqual(form.y + form.height);
    });
  }
});
