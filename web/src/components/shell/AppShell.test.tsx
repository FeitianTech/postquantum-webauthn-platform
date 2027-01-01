import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import type { ComponentType } from 'react';

import { renderApp } from '@/test/app';
import { DETAIL_SCENARIO, keepRecords, savedRecord } from '@/test/credentials';
import { SNAPSHOT_URL, fixtureRoutes, stubFetch } from '@/test/mds';

// The Codec, the credential details dialog and the Analyze Browser panel, each
// throwing while rendering once a test names it in `broken`.
const { broken, breakable } = vi.hoisted(() => {
  const broken = new Set<string>();
  function breakable<P extends object>(name: string, Real: ComponentType<P>) {
    return function Breakable(props: P) {
      if (broken.has(name)) throw new Error(`${name} broke`);
      return <Real {...props} />;
    };
  }
  return { broken, breakable };
});
vi.mock('@/components/codec/CodecSection', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/components/codec/CodecSection')>();
  return { ...actual, CodecSection: breakable('codec', actual.CodecSection) };
});
vi.mock('@/components/credentials/CredentialDetailDialog', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/components/credentials/CredentialDetailDialog')>();
  return { ...actual, CredentialDetailDialog: breakable('details', actual.CredentialDetailDialog) };
});
vi.mock('@/components/analyze-browser/AnalyzeBrowserDialog', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/components/analyze-browser/AnalyzeBrowserDialog')>();
  return { ...actual, AnalyzeBrowserDialog: breakable('panel', actual.AnalyzeBrowserDialog) };
});

/** Expects React to have logged the one render error it caught, `name`'s, and nothing else. */
function expectOneCaughtError(logged: { mock: { calls: unknown[][] } }, name: string) {
  expect(logged.mock.calls).toHaveLength(1);
  expect(logged.mock.calls[0]).toContainEqual(new Error(`${name} broke`));
}

beforeEach(() => {
  // The MDS section loads the fixture snapshot when it is first shown.
  stubFetch(fixtureRoutes());
});

afterEach(() => {
  vi.unstubAllGlobals();
  broken.clear();
});

describe('the app shell', () => {
  // First in the file: the page has not moved from the URL it opened on.
  it('keeps the section the URL names a placeholder until its chunk arrives, then shows it without an entrance', async () => {
    renderApp('#codec');
    const placeholder = screen.getByRole('tabpanel', { name: 'Codec' });

    expect(placeholder).toHaveAttribute('aria-busy', 'true');
    expect(placeholder).toBeEmptyDOMElement();
    await userEvent.keyboard('{Shift}');
    const heading = await screen.findByRole('heading', { level: 2, name: 'Codec' });
    const panel = screen.getByRole('tabpanel', { name: 'Codec' });
    expect(panel).toContainElement(heading);
    expect(panel).not.toHaveAttribute('aria-busy');
    expect(panel.className).not.toContain('animate-[section-in');
  });

  // Before the page has moved: what the URL opened is simply there.
  it('opens on the section the URL names, simply there; a section the person brings up comes in', async () => {
    renderApp('#advanced');
    const advanced = screen.getByRole('tabpanel', { name: 'Advanced Authentication' });

    expect(screen.getByRole('tab', { name: 'Advanced Authentication' })).toHaveAttribute('aria-selected', 'true');
    expect(advanced.className).not.toContain('animate-[section-in');

    await userEvent.click(screen.getByRole('tab', { name: 'Codec' }));
    // The Codec's chunk arrives after the click: it comes in then.
    await screen.findByRole('heading', { level: 2, name: 'Codec' });
    expect(screen.getByRole('tabpanel', { name: 'Codec' }).className).toContain('animate-[section-in');
    await userEvent.click(screen.getByRole('tab', { name: 'Advanced Authentication' }));
    await screen.findByRole('heading', { level: 2, name: 'Advanced Authentication' });
    expect(screen.getByRole('tabpanel', { name: 'Advanced Authentication' }).className).toContain('animate-[section-in');
  });

  it('loads the other sections once the first view is interactive, and keeps them hidden', async () => {
    renderApp();
    expect(document.querySelectorAll('[data-section-placeholder]')).toHaveLength(3);

    await waitFor(() => expect(document.querySelectorAll('[data-section-placeholder]')).toHaveLength(0));
    for (const name of ['Advanced Authentication', 'Codec', 'FIDO MDS Authenticators']) {
      expect(screen.getByRole('heading', { level: 2, name, hidden: true })).not.toBeVisible();
    }
    expect(screen.getByRole('tabpanel', { name: 'Simple Authentication' })).toBeVisible();
  });

  it('fetches the MDS list ahead once the first view is interactive, without hurry and without the cookie', async () => {
    const fetch = stubFetch(fixtureRoutes());
    renderApp();
    const listRequests = () => fetch.mock.calls.filter(([url]) => url === SNAPSHOT_URL);

    await waitFor(() => expect(listRequests()).toHaveLength(1));
    expect(listRequests()[0][1]).toEqual({ cache: 'default', priority: 'low', credentials: 'omit' });
    // Ahead of the MDS page, and without asking anything first.
    expect(fetch.mock.calls.map(([url]) => url)).not.toContain('/api/mds/metadata/info');
  });

  it('fetches the MDS list at once when the URL opens #mds, and shows it from that answer', async () => {
    const fetch = stubFetch(fixtureRoutes());
    renderApp('#mds');

    expect(fetch.mock.calls[0]).toEqual([SNAPSHOT_URL, { cache: 'default', credentials: 'omit' }]);
    await screen.findByRole('table', { name: 'FIDO MDS authenticators' });
    await waitFor(() => expect(document.querySelectorAll('[data-entry-id]').length).toBeGreaterThan(0));
    // Not again once the first view is interactive.
    await waitFor(() => expect(document.querySelectorAll('[data-section-placeholder]')).toHaveLength(0));
    expect(fetch.mock.calls.filter(([url]) => url === SNAPSHOT_URL)).toHaveLength(1);
  });

  it('shows the title, the four sections, Analyze Browser and GitHub', () => {
    renderApp();

    expect(screen.getByRole('heading', { level: 1, name: 'FIDO2/WebAuthn PQC Developer Tools' })).toBeInTheDocument();
    const tabs = within(screen.getByRole('tablist', { name: 'Sections' })).getAllByRole('tab');
    expect(tabs.map((tab) => tab.getAttribute('id'))).toEqual(['nav-tab-simple', 'nav-tab-advanced', 'nav-tab-codec', 'nav-tab-mds']);
    expect(tabs.map((tab) => tab.textContent)).toEqual([
      'Simple AuthenticationSimple Authentication',
      'Advanced AuthenticationAdvanced Authentication',
      'CodecCodec',
      'FIDO MDS AuthenticatorsFIDO MDS Authenticators',
    ]);
    const analyze = screen.getByRole('button', { name: 'Analyze Browser' });
    expect(analyze).toHaveAttribute('aria-haspopup', 'dialog');
    expect(analyze).toHaveAttribute('aria-controls', 'analyze-browser-panel');
    const github = screen.getByRole('link', { name: 'View project on GitHub' });
    expect(github).toHaveAttribute('href', 'https://github.com/FeitianTech/postquantum-webauthn-platform');
    expect(github).toHaveAttribute('target', '_blank');
    expect(github).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('measures the header into --header-height, and again when its size changes', () => {
    const watching = new Map<Element, ResizeObserverCallback>();
    vi.stubGlobal(
      'ResizeObserver',
      class {
        constructor(private callback: ResizeObserverCallback) {}
        observe(target: Element) {
          watching.set(target, this.callback);
        }
        unobserve() {}
        disconnect() {}
      },
    );
    let height = 61;
    const measured = vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
      return { height: this.matches('[data-shell-header]') ? height : 0 } as DOMRect;
    });
    const { unmount } = renderApp();
    const variable = () => document.documentElement.style.getPropertyValue('--header-height');
    expect(variable()).toBe('61px');

    height = 105;
    act(() => watching.get(document.querySelector('[data-shell-header]')!)!([], {} as ResizeObserver));
    expect(variable()).toBe('105px');

    unmount();
    expect(variable()).toBe('');
    measured.mockRestore();
  });

  it('keeps the footer text the site has always had', () => {
    renderApp();
    const footer = screen.getByRole('contentinfo');

    // Any year: tools/update_footer_year.py moves it every January.
    expect(footer.textContent?.replace(/^© \d{4} /, '© YEAR ')).toBe(
      '© YEAR Feitian Technologies Co., Ltd. All rights reserved.' +
        'This is an independent testing platform and is not affiliated with or endorsed by the FIDO Alliance, W3C, or Open Quantum Safe.',
    );
    expect(within(footer).getByText('not affiliated with or endorsed by').tagName).toBe('STRONG');
  });

  it('opens on Simple Authentication, with the saved credentials beside it', async () => {
    renderApp();
    const panel = screen.getByRole('tabpanel', { name: 'Simple Authentication' });

    expect(within(panel).getByRole('heading', { level: 2, name: 'Simple Authentication' })).toBeInTheDocument();
    expect(panel).toHaveTextContent('Register and authenticate with passkeys using default presets.');
    // Simple Authentication has moved: it leads nowhere else.
    expect(within(panel).queryByRole('link', { name: 'Open the current interface' })).toBeNull();
    expect(await within(panel).findByText('No credentials registered yet.')).toBeVisible();
    // The four sections' panels (the Codec's Decode and Encode panels are tabpanels too).
    expect(screen.getAllByRole('tabpanel', { hidden: true }).filter((element) => element.id.startsWith('nav-panel-'))).toHaveLength(4);
  });

  it('switches sections on the page and writes the section to the hash, keeping the history state', async () => {
    renderApp();

    await userEvent.click(screen.getByRole('tab', { name: 'Codec' }));
    await screen.findByRole('heading', { level: 2, name: 'Codec' });
    const panel = screen.getByRole('tabpanel', { name: 'Codec' });
    expect(panel).toHaveTextContent('Decode or encode WebAuthn payloads to inspect their underlying data formats.');
    // The Codec has moved: it leads nowhere else.
    expect(within(panel).queryByRole('link', { name: 'Open the current interface' })).toBeNull();
    expect(within(panel).getByRole('tablist', { name: 'Codec mode' })).toBeInTheDocument();
    expect(screen.queryByRole('tabpanel', { name: 'Simple Authentication' })).toBeNull();
    expect(window.location.hash).toBe('#codec');
    expect(window.location.pathname).toBe('/');
    expect(window.history.state).toEqual({ fromNext: true });
    expect(window.history.length).toBe(1);

    await userEvent.click(screen.getByRole('tab', { name: 'FIDO MDS Authenticators' }));
    await screen.findByRole('heading', { level: 2, name: 'FIDO MDS Authenticators' });
    const mds = screen.getByRole('tabpanel', { name: 'FIDO MDS Authenticators' });
    expect(mds).toHaveTextContent('Explore the authenticators published by the FIDO Metadata Service (MDS).');
    // The MDS list has moved too: it loads its entries, and leads nowhere else.
    expect(within(mds).queryByRole('link', { name: 'Open the current interface' })).toBeNull();
    expect(await within(mds).findByRole('table', { name: 'FIDO MDS authenticators' })).toBeInTheDocument();
  });

  it('gives the Codec its route, which opens nothing inside it', async () => {
    renderApp('#codec/elsewhere');
    await screen.findByRole('heading', { level: 2, name: 'Codec' });
    await waitFor(() => expect(window.location.hash).toBe('#codec'));
  });

  it('opens the section the hash names, and follows the hash when it changes', async () => {
    renderApp('#advanced');

    await screen.findByRole('heading', { level: 2, name: 'Advanced Authentication' });
    expect(screen.getByRole('tabpanel', { name: 'Advanced Authentication' })).toHaveTextContent(
      'Configure WebAuthn registration and authentication requests with detailed settings.',
    );
    expect(screen.getByRole('tab', { name: 'Advanced Authentication' })).toHaveAttribute('aria-selected', 'true');

    act(() => {
      window.location.hash = '#mds';
    });
    await waitFor(() => expect(screen.getByRole('tab', { name: 'FIDO MDS Authenticators' })).toHaveAttribute('aria-selected', 'true'));

    act(() => {
      window.location.hash = '#nothing';
    });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(screen.getByRole('tab', { name: 'FIDO MDS Authenticators' })).toHaveAttribute('aria-selected', 'true');
  });

  it('offers the sections, Analyze Browser and GitHub in a menu sheet on a phone', async () => {
    renderApp();
    const menu = screen.getByRole('button', { name: 'Menu' });
    expect(menu).toHaveAttribute('aria-expanded', 'false');

    await userEvent.click(menu);
    const sheet = await screen.findByRole('dialog', { name: 'Menu' });
    expect(menu).toHaveAttribute('aria-expanded', 'true');
    expect(within(sheet).getByRole('button', { name: 'Simple Authentication' })).toHaveAttribute('aria-current', 'true');
    expect(within(sheet).getByRole('link', { name: 'View project on GitHub' })).toHaveAttribute('target', '_blank');
    expect(within(sheet).getByRole('button', { name: 'Analyze Browser' })).toHaveAttribute('aria-controls', 'analyze-browser-panel');

    await userEvent.click(within(sheet).getByRole('button', { name: 'Codec' }));
    expect(screen.getByRole('tabpanel', { name: 'Codec' })).toBeInTheDocument();
    expect(window.location.hash).toBe('#codec');
    await waitFor(() => expect(menu).toHaveFocus());

    await userEvent.click(menu);
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Menu' })).getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(menu).toHaveAttribute('aria-expanded', 'false'));
  });
  it('opens a saved credential\'s FIDO MDS entry, and Back returns to the Simple tab', async () => {
    Element.prototype.scrollIntoView = vi.fn();
    keepRecords([
      { type: 'simple', credentialId: 'AQID', email: 'alice', aaguidHex: 'f1d0f1d0000040008000000000000001', attestationSummary: { rootValid: true } },
    ]);
    renderApp();
    const panel = screen.getByRole('tabpanel', { name: 'Simple Authentication' });
    const link = await within(panel).findByRole('button', { name: 'FIDO MDS' });
    expect(link).toHaveAttribute('title', 'Open authenticator metadata');

    await userEvent.click(link);
    expect(window.location.hash).toBe('#mds/aaguid:f1d0f1d0-0000-4000-8000-000000000001');
    expect(await screen.findByRole('heading', { level: 3, name: 'Fixture Security Key L1' })).toBeVisible();

    act(() => window.history.back());
    await waitFor(() => expect(screen.getByRole('tabpanel', { name: 'Simple Authentication' })).toBeVisible());
    expect(window.location.hash).toBe('');
    keepRecords();
  });
  it('shows a section that throws while rendering as a notice with Reload, while the header and the others work', async () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {});
    broken.add('codec');
    renderApp('#codec');

    // Its panel, in place of the one the chunk's placeholder was.
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('This section could not be shown. Reload the page to try again.');
    expect(screen.getByRole('tabpanel', { name: 'Codec' })).toContainElement(alert);
    expect(within(alert).getByRole('button', { name: 'Reload' })).toBeVisible();
    expectOneCaughtError(logged, 'codec');

    await userEvent.click(screen.getByRole('tab', { name: 'Simple Authentication' }));
    expect(screen.getByRole('tabpanel', { name: 'Simple Authentication' })).toHaveTextContent('Register and authenticate with passkeys using default presets.');
    await userEvent.click(screen.getByRole('tab', { name: 'FIDO MDS Authenticators' }));
    expect(await screen.findByRole('table', { name: 'FIDO MDS authenticators' })).toBeVisible();
    await userEvent.click(screen.getByRole('tab', { name: 'Codec' }));
    expect(screen.getByRole('tabpanel', { name: 'Codec' })).toHaveTextContent('This section could not be shown.');
    logged.mockRestore();
  });

  it('shows the credential details that throw while rendering as a notice, and keeps the section', async () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {});
    broken.add('details');
    const record = savedRecord(DETAIL_SCENARIO);
    keepRecords([record]);
    renderApp(`#simple/credential/id:${record.credentialIdBase64Url}`);

    const panel = screen.getByRole('tabpanel', { name: 'Simple Authentication' });
    expect(await within(panel).findByRole('alert')).toHaveTextContent('This part could not be shown. Reload the page to try again.');
    expect(within(panel).getByRole('button', { name: 'Reload' })).toBeVisible();
    expect(within(panel).getByRole('heading', { level: 2, name: 'Simple Authentication' })).toBeVisible();
    expectOneCaughtError(logged, 'details');
    await userEvent.click(screen.getByRole('tab', { name: 'Codec' }));
    expect(await screen.findByRole('heading', { level: 2, name: 'Codec' })).toBeVisible();
    keepRecords();
    logged.mockRestore();
  });

  it('shows the Analyze Browser panel that throws while rendering as a notice, and keeps the page', async () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {});
    broken.add('panel');
    renderApp();

    await userEvent.click(screen.getByRole('button', { name: 'Analyze Browser' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('This part could not be shown. Reload the page to try again.');
    expectOneCaughtError(logged, 'panel');
    await userEvent.click(screen.getByRole('tab', { name: 'Codec' }));
    expect(await screen.findByRole('heading', { level: 2, name: 'Codec' })).toBeVisible();
    logged.mockRestore();
  });
});
