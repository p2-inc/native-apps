/**
 * @vitest-environment jsdom
 * @vitest-environment-options { "url": "http://localhost:5173/app?tab=1" }
 */
/**
 * The SSO cookie session's navigations (spec/22 §6) in a DOM: the form the SDK posts after a login
 * (top-level in `redirect` mode, into a popup in `popup` mode) and the return through the web fallback
 * redirect URI. Requests replay `SsoCookieIT`.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { LoginController, MemoryStore, SSO_COOKIE_PENDING_KEY, type KeyValueStore, type LoginResult, type SsoCookieResult } from '../src';
import { exchange, loadTranscript, replay } from './support';

const CLIENT = 'demo-web-sso';
const CALLBACK = 'http://localhost:5173/callback.html';
const SIGN_IN = 'SsoCookieIT.aSignedInWebAppSetsTheBrowserSessionOfItsOwnUserSession';
const FETCH_SET = 'SsoCookieIT.theFetchFormSetsTheCookieOfTheSameUserSessionWithoutANavigation';

/** A store that is not `MemoryStore`, so `redirect` mode treats it as persistent (as IndexedDB). */
function persistentStore(): KeyValueStore {
  const memory = new MemoryStore();
  return { get: (k) => memory.get(k), set: (k, v) => memory.set(k, v), remove: (k) => memory.remove(k) };
}

interface Submitted {
  action: string;
  target: string;
  method: string;
  fields: Map<string, string>;
}

let submitted: Submitted[] = [];

beforeEach(() => {
  submitted = [];
  sessionStorage.clear();
  vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(function (this: HTMLFormElement) {
    const fields = new Map<string, string>();
    for (const input of Array.from(this.querySelectorAll('input'))) fields.set(input.name, input.value);
    submitted.push({ action: this.action, target: this.target, method: this.method, fields });
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  window.history.replaceState(null, '', '/app?tab=1');
});

async function signIn(controller: LoginController): Promise<void> {
  await controller.start();
  const current = () => {
    const phase = controller.state.phase;
    if (phase.kind !== 'challenges') throw new Error(`no challenge on screen: ${phase.kind}`);
    return phase.selected;
  };
  await controller.submit({ kind: 'username', username: 'sso-hana' }, current());
  await controller.submit({ kind: 'password', password: 'hana-password' }, current());
}

describe('SSO cookie navigations', () => {
  it('redirect mode posts the code from the page after a login, and the return restores the session', async () => {
    const t = loadTranscript(SIGN_IN);
    const { kc, transport } = replay([SIGN_IN], CLIENT, { configure: { ssoCookie: 'redirect', storage: persistentStore() } });
    const results: LoginResult[] = [];
    const controller = new LoginController(kc, { mode: { kind: 'login', parameters: { scope: 'openid profile' } }, onResult: (r) => results.push(r) });
    await signIn(controller);
    // The result is reported first; then the page leaves for Keycloak.
    expect(results[0]?.kind).toBe('authorized');
    await vi.waitFor(() => expect(submitted).toHaveLength(1));
    expect(transport.remaining).toBe(0);

    const form = submitted[0]!;
    const minted = exchange(t, 5).response.json as Record<string, string>;
    expect(form.action).toBe(minted.cookie_endpoint);
    expect(form.method).toBe('post');
    expect(form.target).toBe('_self');
    expect(form.fields.get('client_id')).toBe(CLIENT);
    expect(form.fields.get('sso_code')).toBe(minted.sso_code);
    expect(form.fields.get('redirect_uri')).toBe(CALLBACK);
    expect(form.fields.get('code_verifier')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const state = form.fields.get('state')!;
    expect(JSON.parse(sessionStorage.getItem(SSO_COOKIE_PENDING_KEY)!)).toEqual({ state, returnTo: 'http://localhost:5173/app?tab=1' });

    // Keycloak sends the browser to the callback page, which hands the URL to the app.
    window.history.replaceState(null, '', `/?sso_cookie=set&state=${state}`);
    const callback = await kc.handleRedirectCallback();
    expect(callback?.ssoCookie).toBe('set');
    expect(callback?.returnTo).toBe('http://localhost:5173/app?tab=1');
    expect(callback?.credentials.accessToken).toBeDefined();
    expect(window.location.href).toBe('http://localhost:5173/app?tab=1');
    expect(sessionStorage.getItem(SSO_COOKIE_PENDING_KEY)).toBeNull();
    // Only once.
    window.history.replaceState(null, '', `/?sso_cookie=set&state=${state}`);
    expect((await kc.handleRedirectCallback())?.ssoCookie).toBeUndefined();
  });

  it('a return with another state is not this tab’s', async () => {
    const { kc } = replay([SIGN_IN], CLIENT, { seqs: [], configure: { ssoCookie: 'redirect' } });
    sessionStorage.setItem(SSO_COOKIE_PENDING_KEY, JSON.stringify({ state: 'mine', returnTo: '/app' }));
    window.history.replaceState(null, '', '/?sso_cookie=set&state=forged');
    expect(await kc.handleRedirectCallback()).toBeUndefined();
    expect(sessionStorage.getItem(SSO_COOKIE_PENDING_KEY)).not.toBeNull();
  });

  it('redirect mode needs a persistent store: with memory it warns and stays', async () => {
    const warnings: string[] = [];
    const { kc, transport } = replay([SIGN_IN], CLIENT, {
      seqs: [1, 2, 3, 4],
      configure: { ssoCookie: 'redirect', storage: 'memory', onWarning: (m) => warnings.push(m) },
    });
    const results: LoginResult[] = [];
    await signIn(new LoginController(kc, { mode: { kind: 'login', parameters: { scope: 'openid profile' } }, onResult: (r) => results.push(r) }));
    expect(results[0]?.kind).toBe('authorized');
    expect(submitted).toHaveLength(0);
    expect(warnings.some((w) => w.includes('persistent store'))).toBe(true);
    expect(transport.remaining).toBe(0);
  });

  it('popup mode posts the code into a popup and waits for the callback', async () => {
    const popup = { closed: false, location: { href: 'about:blank' }, close: vi.fn() };
    const open = vi.spyOn(window, 'open').mockImplementation(() => popup as unknown as Window);
    const { kc, transport } = replay([SIGN_IN], CLIENT, { configure: { ssoCookie: 'popup' } });
    vi.mocked(HTMLFormElement.prototype.submit).mockImplementation(function (this: HTMLFormElement) {
      const fields = new Map<string, string>();
      for (const input of Array.from(this.querySelectorAll('input'))) fields.set(input.name, input.value);
      submitted.push({ action: this.action, target: this.target, method: this.method, fields });
      // Keycloak sets the cookie and sends the popup to the callback page.
      popup.location.href = `${CALLBACK}?sso_cookie=set&state=${fields.get('state')}`;
    });
    await signIn(new LoginController(kc, { mode: { kind: 'login', parameters: { scope: 'openid profile' } } }));
    await vi.waitFor(() => expect(popup.close).toHaveBeenCalled(), { timeout: 2000 });
    expect(open).toHaveBeenCalledWith('about:blank', 'keycloak-web-fallback', expect.any(String));
    expect(submitted[0]!.target).toBe('keycloak-web-fallback');
    expect(submitted[0]!.fields.get('sso_code')).toBeDefined();
    expect(transport.remaining).toBe(0);
  });
});

describe('SSO cookie, fetch mode in a page', () => {
  it('sets the cookie after a login in the background: no form, no popup, the outcome reported', async () => {
    const open = vi.spyOn(window, 'open');
    const outcomes: SsoCookieResult[] = [];
    const { kc, transport } = replay([FETCH_SET], CLIENT, { seqs: [1, 2, 3, 4, 6, 7, 8], configure: { ssoCookie: 'fetch', onSsoCookie: (r) => outcomes.push(r) } });
    const results: LoginResult[] = [];
    await signIn(new LoginController(kc, { mode: { kind: 'login', parameters: { scope: 'openid profile' } }, onResult: (r) => results.push(r) }));
    expect(results[0]?.kind).toBe('authorized');
    await vi.waitFor(() => expect(outcomes).toEqual([{ status: 'set', mode: 'fetch' }]));
    expect(submitted).toHaveLength(0);
    expect(open).not.toHaveBeenCalled();
    expect(window.location.href).toBe('http://localhost:5173/app?tab=1');
    expect(transport.remaining).toBe(0);
  });

  it('on cross_site_blocked nothing navigates; a click can still set it through the popup', async () => {
    const popup = { closed: false, location: { href: 'about:blank' }, close: vi.fn() };
    const open = vi.spyOn(window, 'open').mockImplementation(() => popup as unknown as Window);
    const outcomes: SsoCookieResult[] = [];
    // #5: the status check says the browser kept nothing; #9: the code the popup posts.
    const { kc, transport } = replay([FETCH_SET], CLIENT, { seqs: [1, 2, 3, 4, 6, 7, 5, 9], configure: { ssoCookie: 'fetch', onSsoCookie: (r) => outcomes.push(r) } });
    await signIn(new LoginController(kc, { mode: { kind: 'login', parameters: { scope: 'openid profile' } } }));
    await vi.waitFor(() => expect(outcomes).toEqual([{ status: 'refused', mode: 'fetch', reason: 'cross_site_blocked' }]));
    expect(submitted).toHaveLength(0);
    expect(open).not.toHaveBeenCalled();
    expect(window.location.href).toBe('http://localhost:5173/app?tab=1');

    vi.mocked(HTMLFormElement.prototype.submit).mockImplementation(function (this: HTMLFormElement) {
      const fields = new Map<string, string>();
      for (const input of Array.from(this.querySelectorAll('input'))) fields.set(input.name, input.value);
      submitted.push({ action: this.action, target: this.target, method: this.method, fields });
      popup.location.href = `${CALLBACK}?sso_cookie=set&state=${fields.get('state')}`;
    });
    // The app's "Sign in to the account console too" button.
    const result = await kc.setSsoCookie({ mode: 'popup' });
    expect(result).toEqual({ status: 'set', mode: 'popup' });
    expect(open).toHaveBeenCalledTimes(1);
    expect(submitted[0]!.target).toBe('keycloak-web-fallback');
    expect(submitted[0]!.fields.has('response_mode')).toBe(false);
    expect(outcomes.at(-1)).toEqual(result);
    expect(transport.remaining).toBe(0);
  });

  it('a blocked popup is reported, not thrown', async () => {
    vi.spyOn(window, 'open').mockImplementation(() => null);
    const { kc } = replay([FETCH_SET], CLIENT, { seqs: [1, 2, 3, 4], configure: { ssoCookie: 'fetch' } });
    await signIn(new LoginController(kc, { mode: { kind: 'login', parameters: { scope: 'openid profile' } }, ssoCookie: false }));
    const result = await kc.setSsoCookie({ mode: 'popup' });
    expect(result).toMatchObject({ status: 'refused', mode: 'popup' });
  });
});
