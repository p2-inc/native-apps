/**
 * The SSO cookie session (spec/22 §6) against the `SsoCookieIT` transcripts: the one-time code, the
 * browser fallback of a signed-in user going through the cookie endpoint, and sign-out ending the
 * whole Keycloak session. The navigations themselves are not in the transcripts (the server ITs drive
 * them); `ssoCookie.dom.test.ts` checks the form the SDK posts.
 */
import { describe, expect, it } from 'vitest';
import { FetchTransport, NativeAuthErrorCode, PopupPresenter, accessTokenClaims, decodeForm, parseSsoCookieCallback, type SsoCookieResult } from '../src';
import { authorized, expectError, exchange, loadTranscript, replay, usernamePassword } from './support';

const CLIENT = 'demo-web-sso';
const CALLBACK = 'http://localhost:5173/callback.html';
const PARAMETERS = { scope: 'openid profile' };
const IVAN = ['sso-ivan', 'ivan-password'] as const;
const SIGN_IN = 'SsoCookieIT.aSignedInWebAppSetsTheBrowserSessionOfItsOwnUserSession';
const SIGN_OUT = 'SsoCookieIT.signingOutEndsTheBrowserSessionToo';
const SETTING_OFF = 'SsoCookieIT.theSettingIsOffByDefaultAndTheCodeNeedsTheSessionsKey';
const FALLBACK = 'SsoCookieIT.theBrowserFallbackSkipsTheLoginOnceTheCookieIsSet';
const FETCH_SET = 'SsoCookieIT.theFetchFormSetsTheCookieOfTheSameUserSessionWithoutANavigation';
const FETCH_REFUSED = 'SsoCookieIT.theFetchFormRefusesAnotherOriginAndAUsedCodeWithErrorsOnlyTheAppCanRead';

/** A popup that records what it was asked to do and answers with a scripted callback. */
class ScriptedPopup extends PopupPresenter {
  readonly submitted: { action: string; fields: [string, string][]; redirectUri: string }[] = [];
  readonly opened: string[] = [];
  constructor(private readonly callback: (fields: Map<string, string>) => string) {
    super();
  }
  override prepare(): void {}
  override submit(action: string, fields: [string, string][], redirectUri: string): Promise<string> {
    this.submitted.push({ action, fields, redirectUri });
    return Promise.resolve(this.callback(new Map(fields)));
  }
  override authenticate(url: string): Promise<string> {
    this.opened.push(url);
    return Promise.reject(new Error('the fallback should have gone through the cookie endpoint'));
  }
}

describe('SSO cookie session', () => {
  it('trades the post-login auth_session for a one-time code bound to a verifier', async () => {
    const { kc, transport, transcripts } = replay([SIGN_IN], CLIENT, { configure: { ssoCookie: 'popup' } });
    const credentials = authorized(await usernamePassword(await kc.authentication().startLogin(PARAMETERS), 'sso-hana', 'hana-password')).credentials;
    expect(credentials.tokenType).toBe('DPoP');
    await kc.credentialsManager().store(credentials);

    const code = await kc.ssoCookie().code();
    const recorded = exchange(transcripts[0]!, 5).response.json as Record<string, unknown>;
    expect(code.ssoCode).toBe(recorded.sso_code);
    expect(code.expiresIn).toBe(60);
    expect(code.cookieEndpoint).toBe(recorded.cookie_endpoint);
    expect(code.redirectUri).toBe(CALLBACK);
    expect(code.codeVerifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const mint = transport.sent.at(-1)!;
    expect(mint.headers.DPoP?.split('.')).toHaveLength(3);
    // The verifier stays in the page; only its S256 challenge goes to the code endpoint.
    expect(mint.body).not.toContain(code.codeVerifier);
    expect(transport.remaining).toBe(0);

    const fields = new Map(kc.ssoCookie().fields(code, { state: 's1' }));
    expect([...fields.keys()]).toEqual(['client_id', 'sso_code', 'code_verifier', 'redirect_uri', 'state']);
    expect(fields.get('code_verifier')).toBe(code.codeVerifier);
  });

  it('is refused while the client setting is off, and needs a signed-in user', async () => {
    const { kc } = replay([SETTING_OFF], 'demo-web', { seqs: [1, 2, 3, 4, 5], configure: { ssoCookie: 'redirect' } });
    await expect(kc.ssoCookie().code()).rejects.toMatchObject({ code: NativeAuthErrorCode.credentialsNotFound });
    const credentials = authorized(await usernamePassword(await kc.authentication().startLogin(PARAMETERS), 'sso-hana', 'hana-password')).credentials;
    await kc.credentialsManager().store(credentials);
    const error = await expectError(() => kc.ssoCookie().code());
    expect(error.code).toBe('unauthorized_client');
    expect(error.statusCode).toBe(403);
  });

  it('a step-up that continues in the browser sets the cookie on its way to Keycloak', async () => {
    const t = loadTranscript(FALLBACK);
    const stepUp = exchange(t, 6).response.json as Record<string, string>;
    const code = exchange(t, 7).request.form!.code!;
    const popup = new ScriptedPopup(() => `${CALLBACK}?state=${stepUp.state}&code=${code}&kc_action_status=success`);
    // The SDK mints the code after the step-up answered redirect_to_web: #6 before #5.
    const { kc, transport } = replay([FALLBACK], CLIENT, { seqs: [1, 2, 3, 4, 6, 5, 7], presenter: popup, configure: { ssoCookie: 'popup' } });
    const login = authorized(await usernamePassword(await kc.authentication().startLogin(PARAMETERS), 'sso-hana', 'hana-password')).credentials;
    await kc.credentialsManager().store(login);

    const flow = await kc.authentication().requiredAction('UPDATE_PROFILE', PARAMETERS);
    const step = await flow.start();
    if (step.kind !== 'redirectToWeb') throw new Error(`expected redirectToWeb, got ${step.kind}`);
    const credentials = await kc.webFallback().complete(step.request, flow);

    expect(popup.opened).toEqual([]);
    const submitted = popup.submitted[0]!;
    expect(submitted.action).toBe(`${t.base_url}/realms/demo/native-auth/sso-cookie`);
    expect(submitted.redirectUri).toBe(CALLBACK);
    const fields = new Map(submitted.fields);
    expect(fields.get('request_uri')).toBe(step.request.requestUri);
    expect(fields.get('redirect_uri')).toBe(CALLBACK);
    expect(fields.get('client_id')).toBe(CLIENT);
    expect(flow.kcActionStatus).toBe('success');
    expect(accessTokenClaims(credentials)?.sid).toBe(accessTokenClaims(login)?.sid);
    expect(transport.remaining).toBe(0);
  });

  it('without the option the browser fallback goes to Keycloak directly', async () => {
    const t = loadTranscript(FALLBACK);
    const stepUp = exchange(t, 6).response.json as Record<string, string>;
    const code = exchange(t, 7).request.form!.code!;
    const opened: string[] = [];
    const presenter = {
      authenticate: async (url: string) => {
        opened.push(url);
        return `${CALLBACK}?state=${stepUp.state}&code=${code}`;
      },
    };
    const { kc, transport } = replay([FALLBACK], CLIENT, { seqs: [1, 2, 3, 4, 6, 7], presenter });
    await kc.credentialsManager().store(
      authorized(await usernamePassword(await kc.authentication().startLogin(PARAMETERS), 'sso-hana', 'hana-password')).credentials
    );
    const flow = await kc.authentication().requiredAction('UPDATE_PROFILE', PARAMETERS);
    const step = await flow.start();
    if (step.kind !== 'redirectToWeb') throw new Error('expected redirectToWeb');
    await kc.webFallback().complete(step.request, flow);
    expect(new URL(opened[0]!).pathname.endsWith('/protocol/openid-connect/auth')).toBe(true);
    expect(transport.remaining).toBe(0);
  });

  it('signing out ends the whole Keycloak session, then revokes the refresh token', async () => {
    const { kc, transport, transcripts } = replay([SIGN_OUT], CLIENT, { seqs: [1, 2, 3, 4, 6, 7, 8], configure: { ssoCookie: 'redirect' } });
    const credentials = authorized(await usernamePassword(await kc.authentication().startLogin(PARAMETERS), 'sso-hana', 'hana-password')).credentials;
    await kc.credentialsManager().store(credentials);
    await kc.signOut();
    const [logout, revoke] = transport.sent.slice(-2);
    expect(new URL(logout!.url).pathname).toBe('/realms/demo/native-auth/sso-cookie/logout');
    expect(logout!.headers.DPoP).toBeDefined();
    expect(new URL(revoke!.url).pathname).toBe('/realms/demo/protocol/openid-connect/revoke');
    expect(kc.credentialsManager().snapshot).toBeUndefined();

    // The session is gone: its auth_session no longer buys a code.
    expect(exchange(transcripts[0]!, 8).request.form!.auth_session).toBe(credentials.authSession);
    const error = await expectError(() => kc.ssoCookie().code(credentials.authSession));
    expect(error.code).toBe(NativeAuthErrorCode.invalidSession);
    expect(transport.remaining).toBe(0);
  });

  it('with the option off, signing out only revokes the refresh token', async () => {
    const { kc, transport } = replay([SIGN_OUT], CLIENT, { seqs: [1, 2, 3, 4, 7] });
    await kc.credentialsManager().store(
      authorized(await usernamePassword(await kc.authentication().startLogin(PARAMETERS), 'sso-hana', 'hana-password')).credentials
    );
    await kc.signOut();
    expect(new URL(transport.sent.at(-1)!.url).pathname).toBe('/realms/demo/protocol/openid-connect/revoke');
    expect(transport.remaining).toBe(0);
  });

  it('reads the return from Keycloak', () => {
    expect(parseSsoCookieCallback(`${CALLBACK}?sso_cookie=set&state=s1`)).toEqual({ state: 's1', set: true });
    const failed = parseSsoCookieCallback(`${CALLBACK}?error=invalid_grant&error_description=used&state=s2`)!;
    expect(failed.set).toBe(false);
    expect(failed.state).toBe('s2');
    expect(failed.error?.code).toBe('invalid_grant');
    // An authorization response is not an SSO cookie return.
    expect(parseSsoCookieCallback(`${CALLBACK}?code=c&state=s3`)).toBeUndefined();
  });
});

describe('SSO cookie session, fetch mode', () => {
  async function signedIn(seqs: number[], name = FETCH_SET, user: readonly [string, string] = ['sso-hana', 'hana-password']) {
    const results: SsoCookieResult[] = [];
    const harness = replay([name], CLIENT, { seqs, configure: { ssoCookie: 'fetch', onSsoCookie: (r) => results.push(r) } });
    const credentials = authorized(await usernamePassword(await harness.kc.authentication().startLogin(PARAMETERS), user[0], user[1])).credentials;
    await harness.kc.credentialsManager().store(credentials);
    return { ...harness, credentials, results };
  }

  it('posts the code with a credentialed fetch, then confirms with the status check', async () => {
    // #5 is the status check before the cookie was set; the SDK asks only after (#8).
    const { kc, transport, credentials, results } = await signedIn([1, 2, 3, 4, 6, 7, 8]);
    const result = await kc.setSsoCookie();
    expect(result).toEqual({ status: 'set', mode: 'fetch' });
    expect(results).toEqual([result]);

    const [mint, cookie, status] = transport.sent.slice(-3);
    // The mint is a plain CORS request with the DPoP proof and no cookies.
    expect(mint!.credentials).toBeUndefined();
    expect(mint!.headers.DPoP).toBeDefined();
    // The fetch form carries the browser's cookies, no DPoP proof (a simple request), and asks for JSON.
    expect(cookie!.credentials).toBe('include');
    expect(cookie!.headers.DPoP).toBeUndefined();
    expect(cookie!.headers['Content-Type']).toBe('application/x-www-form-urlencoded; charset=UTF-8');
    const fields = new Map(decodeForm(cookie!.body!));
    expect(fields.get('response_mode')).toBe('json');
    expect(fields.get('code_verifier')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(fields.has('state')).toBe(false);
    // The status check asks about the app's own user session only.
    expect(status!.credentials).toBe('include');
    expect(new Map(decodeForm(status!.body!)).get('sid')).toBe(accessTokenClaims(credentials)?.sid);
    expect(transport.remaining).toBe(0);
  });

  it('reports cross_site_blocked when Keycloak set the cookie but the browser did not keep it', async () => {
    // The status check answers false (#5): what a browser that blocks third-party cookies leads to.
    const { kc, transport, results } = await signedIn([1, 2, 3, 4, 6, 7, 5]);
    const result = await kc.setSsoCookie();
    expect(result).toEqual({ status: 'refused', mode: 'fetch', reason: 'cross_site_blocked' });
    expect(results).toEqual([result]);
    expect(transport.remaining).toBe(0);
  });

  it('reports Keycloak’s refusal with its error', async () => {
    const denied = await signedIn([1, 2, 3, 4, 5, 6], FETCH_REFUSED, IVAN);
    const r1 = await denied.kc.setSsoCookie();
    expect(r1).toMatchObject({ status: 'refused', mode: 'fetch', reason: 'access_denied' });
    expect(r1.status === 'refused' && r1.error?.statusCode).toBe(403);

    const used = await signedIn([1, 2, 3, 4, 5, 11], FETCH_REFUSED, IVAN);
    expect(await used.kc.setSsoCookie()).toMatchObject({ status: 'refused', reason: 'invalid_grant' });
    expect(used.transport.remaining).toBe(0);
  });

  it('reports the client setting being off, and a signed-out user', async () => {
    const results: SsoCookieResult[] = [];
    const { kc } = replay([SETTING_OFF], 'demo-web', { seqs: [1, 2, 3, 4, 5], configure: { ssoCookie: 'fetch', onSsoCookie: (r) => results.push(r) } });
    expect(await kc.setSsoCookie()).toMatchObject({ status: 'refused', reason: NativeAuthErrorCode.credentialsNotFound });
    await kc.credentialsManager().store(
      authorized(await usernamePassword(await kc.authentication().startLogin(PARAMETERS), 'sso-hana', 'hana-password')).credentials
    );
    expect(await kc.setSsoCookie()).toMatchObject({ status: 'refused', mode: 'fetch', reason: 'unauthorized_client' });
    expect(results.map((r) => r.status)).toEqual(['refused', 'refused']);
  });

  it('FetchTransport sends cookies only when a request asks for them', async () => {
    const seen: RequestInit[] = [];
    const transport = new FetchTransport(1000, async (_url, init) => {
      seen.push(init!);
      return new Response('{}', { status: 200 });
    });
    await transport.send({ method: 'POST', url: 'https://auth.example.com/x', headers: {} });
    await transport.send({ method: 'POST', url: 'https://auth.example.com/x', headers: {}, credentials: 'include' });
    expect(seen.map((i) => i.credentials)).toEqual(['omit', 'include']);
  });
});
