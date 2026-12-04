import type { CredentialsManager } from './credentials';
import { DPoPSigner } from './dpop';
import { base64UrlEncode, randomBytes } from './encoding';
import { NativeAuthError, NativeAuthErrorCode } from './errors';
import { generatePkce } from './flow';
import { asObject, int, str } from './json';
import { FORM_CONTENT_TYPE, encodeForm, responseJson, type HttpResponse, type Transport } from './transport';

/**
 * Whether and how the SDK sets Keycloak's browser SSO cookie for the signed-in session (spec/22 §6).
 * The client needs `native-auth.web-sso-cookie=true`.
 *
 * - `off` (default): only the app is signed in; the IndexedDB refresh token keeps its session.
 * - `fetch` (recommended): after each login the SDK posts a one-time code to Keycloak with a background
 *   credentialed `fetch`, with no navigation, then asks Keycloak whether the browser kept the cookie.
 *   This works when Keycloak and the app share a registrable domain (`auth.example.com` and
 *   `app.example.com`, the custom domain setup): the request is same-site and the browser stores the
 *   cookie first-party. On a deployment without a matching custom domain the browser may drop it; the
 *   outcome (`onSsoCookie`) then says `refused` with `cross_site_blocked`, and the app can offer
 *   `KeycloakWeb.setSsoCookie({ mode: 'popup' })` from a click.
 * - `redirect` (fallback for deployments without a matching custom domain): after each login the page
 *   posts the code in a top-level navigation and comes back through the web fallback redirect URI
 *   (`KeycloakWeb.handleRedirectCallback()`).
 * - `popup` (fallback for deployments without a matching custom domain): a small popup posts the code
 *   when the browser still counts the login click as user activation; otherwise `setSsoCookie()` from
 *   a click sets it.
 *
 * In every mode the browser fallback's popup sets the cookie on its way to Keycloak's page, and
 * `signOut()` ends the whole Keycloak session (every app in it), not only the app's part.
 */
export type SsoCookieMode = 'off' | 'fetch' | 'redirect' | 'popup';

/** Why the SDK reports `refused`: the browser did not keep the cookie despite Keycloak setting it. */
export const SSO_COOKIE_CROSS_SITE_BLOCKED = 'cross_site_blocked';

/**
 * The outcome of setting the SSO cookie, reported to `KeycloakWebOptions.onSsoCookie` and returned by
 * `KeycloakWeb.setSsoCookie()`. The app's own session is never affected.
 */
export type SsoCookieResult =
  | { status: 'set'; mode: 'fetch' | 'redirect' | 'popup' }
  | {
      status: 'refused';
      mode: 'fetch' | 'redirect' | 'popup';
      /**
       * `cross_site_blocked`: Keycloak set the cookie but the browser did not keep it (Keycloak is on
       * another site than the app; a custom domain on the app's domain fixes it, `popup` or `redirect`
       * work around it). Otherwise the error code: Keycloak's (`unauthorized_client` when the client
       * setting is off, `access_denied`, `invalid_grant`, `invalid_session`, `invalid_dpop_proof`) or
       * the SDK's (`credentials_not_found`, `network_error`, `web_fallback_failed` for a blocked popup,
       * `web_fallback_cancelled`).
       */
      reason: string;
      error?: NativeAuthError;
    };

/** A one-time code from `POST /native-auth/sso-cookie/code` and the verifier it is bound to. */
export interface SsoCookieCode {
  ssoCode: string;
  expiresIn: number;
  /** Where the browser posts the code (`/native-auth/sso-cookie`). */
  cookieEndpoint: string;
  /** The client's web fallback redirect URI: where Keycloak sends the browser back. */
  redirectUri: string;
  /** The PKCE verifier the code is bound to; posted with it, never sent to the code endpoint. */
  codeVerifier: string;
}

/** What `parseSsoCookieCallback` reads from the URL Keycloak returned to. */
export interface SsoCookieCallback {
  state?: string;
  /** `true` when Keycloak set the cookie. */
  set: boolean;
  error?: NativeAuthError;
}

/** What a `redirect` keeps in `sessionStorage` until the page comes back. */
interface PendingSsoCookie {
  state: string;
  returnTo: string;
}

export const SSO_COOKIE_PENDING_KEY = 'keycloak-web:pending-sso-cookie';

/**
 * The server half of the SSO cookie session (spec/22 §6): mints the one-time code with the
 * post-login `auth_session` and the DPoP key, posts it with a credentialed `fetch` or builds the
 * navigation's form, confirms that the browser kept the cookie, reads a navigation's return, and ends
 * the whole session on sign-out.
 */
export class SsoCookie {
  constructor(
    private readonly clientId: string,
    private readonly issuer: string,
    private readonly transport: Transport,
    private readonly dpop: DPoPSigner | undefined,
    private readonly credentials: CredentialsManager
  ) {}

  endpoint(path: string): string {
    return `${this.issuer}/native-auth/${path}`;
  }

  /**
   * Trades the post-login `auth_session` (the stored one by default) for a one-time code. Errors:
   * `credentials_not_found` when nobody is signed in, `unauthorized_client` when the client's setting
   * is off, `invalid_session` when the session ended or the DPoP key differs.
   */
  async code(authSession?: string): Promise<SsoCookieCode> {
    const session = authSession ?? (await this.credentials.authSession());
    if (session === undefined) {
      throw new NativeAuthError(NativeAuthErrorCode.credentialsNotFound, 'No post-login auth_session is stored; log in first');
    }
    const pkce = await generatePkce();
    const response = await this.post(this.endpoint('sso-cookie/code'), [
      ['client_id', this.clientId],
      ['auth_session', session],
      ['code_challenge', pkce.challenge],
      ['code_challenge_method', 'S256'],
    ]);
    const json = asObject(responseJson(response));
    if (response.status !== 200 || json === undefined) throw NativeAuthError.fromResponse(response);
    const ssoCode = str(json.sso_code);
    const cookieEndpoint = str(json.cookie_endpoint);
    const redirectUri = str(json.redirect_uri);
    if (ssoCode === undefined || cookieEndpoint === undefined || redirectUri === undefined) {
      throw new NativeAuthError(NativeAuthErrorCode.invalidResponse, 'SSO cookie code response is incomplete', {
        statusCode: 200,
        details: json,
      });
    }
    return { ssoCode, expiresIn: int(json.expires_in) ?? 60, cookieEndpoint, redirectUri, codeVerifier: pkce.verifier };
  }

  /**
   * The navigation's form fields. With `requestUri` (a pending `redirect_to_web`) Keycloak continues
   * to the authorization endpoint instead of returning to the app.
   */
  fields(code: SsoCookieCode, options: { state?: string; requestUri?: string } = {}): [string, string][] {
    const fields: [string, string][] = [
      ['client_id', this.clientId],
      ['sso_code', code.ssoCode],
      ['code_verifier', code.codeVerifier],
      ['redirect_uri', code.redirectUri],
    ];
    if (options.state !== undefined) fields.push(['state', options.state]);
    if (options.requestUri !== undefined) fields.push(['request_uri', options.requestUri]);
    return fields;
  }

  /** Remembers a `redirect` so `handleCallback` recognizes the return. */
  rememberRedirect(state: string, returnTo: string): void {
    const pending: PendingSsoCookie = { state, returnTo };
    sessionStorage.setItem(SSO_COOKIE_PENDING_KEY, JSON.stringify(pending));
  }

  /**
   * After a `redirect`: the outcome on `href` and where to go next; `undefined` when this page load
   * is not the return of a `redirect` started in this tab.
   */
  handleCallback(href: string): (SsoCookieCallback & { returnTo: string }) | undefined {
    if (typeof sessionStorage === 'undefined') return undefined;
    const raw = sessionStorage.getItem(SSO_COOKIE_PENDING_KEY);
    if (raw === null) return undefined;
    const callback = parseSsoCookieCallback(href);
    if (callback === undefined) return undefined;
    const pending = JSON.parse(raw) as PendingSsoCookie;
    if (callback.state !== pending.state) return undefined;
    sessionStorage.removeItem(SSO_COOKIE_PENDING_KEY);
    return { ...callback, returnTo: pending.returnTo };
  }

  /**
   * The fetch form (spec/22 §6.3): posts the code with `credentials: 'include'` and
   * `response_mode=json`, so Keycloak's answer sets the cookie in the background. No DPoP proof: the
   * code and its verifier are the credential, and the request stays a CORS simple request. Resolves
   * when Keycloak set the cookie; whether the browser kept it is `status()`'s question. Errors:
   * Keycloak's (`access_denied`, `invalid_grant`, `unauthorized_client`), `network_error`.
   */
  async fetchCookie(code: SsoCookieCode): Promise<void> {
    const response = await this.transport.send({
      method: 'POST',
      url: code.cookieEndpoint,
      headers: { Accept: 'application/json', 'Content-Type': FORM_CONTENT_TYPE },
      body: encodeForm([...this.fields(code), ['response_mode', 'json']]),
      credentials: 'include',
    });
    const json = asObject(responseJson(response));
    if (response.status !== 200 || json?.sso_cookie !== 'set') throw NativeAuthError.fromResponse(response);
  }

  /**
   * Whether the browser carries Keycloak's cookie for the user session `sid` (the `sid` of the app's
   * tokens): `POST /native-auth/sso-cookie/status`, credentialed. Keycloak answers only the app's own
   * origin, and only with a boolean.
   */
  async status(sid: string): Promise<boolean> {
    const response = await this.transport.send({
      method: 'POST',
      url: this.endpoint('sso-cookie/status'),
      headers: { Accept: 'application/json', 'Content-Type': FORM_CONTENT_TYPE },
      body: encodeForm([
        ['client_id', this.clientId],
        ['sid', sid],
      ]),
      credentials: 'include',
    });
    const json = asObject(responseJson(response));
    if (response.status !== 200 || json === undefined || typeof json.active !== 'boolean') throw NativeAuthError.fromResponse(response);
    return json.active;
  }

  /**
   * Ends the whole Keycloak session behind the post-login `auth_session`, every app in it included
   * (`POST /native-auth/sso-cookie/logout`).
   */
  async logout(authSession?: string): Promise<void> {
    const session = authSession ?? (await this.credentials.authSession());
    if (session === undefined) return;
    const response = await this.post(this.endpoint('sso-cookie/logout'), [
      ['client_id', this.clientId],
      ['auth_session', session],
    ]);
    if (response.status < 200 || response.status > 299) throw NativeAuthError.fromResponse(response);
  }

  private async post(url: string, fields: [string, string][]): Promise<HttpResponse> {
    let response = await this.transport.send(await this.request(url, fields));
    const nonce = this.dpop !== undefined ? DPoPSigner.nonceChallenge(response) : undefined;
    if (nonce !== undefined) {
      this.dpop!.setNonce(nonce, url);
      response = await this.transport.send(await this.request(url, fields));
    }
    return response;
  }

  private async request(url: string, fields: [string, string][]) {
    const headers: Record<string, string> = { Accept: 'application/json', 'Content-Type': FORM_CONTENT_TYPE };
    if (this.dpop !== undefined) headers.DPoP = await this.dpop.proof('POST', url);
    return { method: 'POST', url, headers, body: encodeForm(fields) };
  }
}

/** A random `state` for the navigation. */
export function ssoCookieState(): string {
  return base64UrlEncode(randomBytes(16));
}

/**
 * Reads Keycloak's return from `href`: `sso_cookie=set` or an OAuth `error`, with `state`.
 * `undefined` when the URL carries neither.
 */
export function parseSsoCookieCallback(href: string): SsoCookieCallback | undefined {
  const url = new URL(href);
  const params = url.searchParams;
  const state = params.get('state') ?? undefined;
  if (params.get('sso_cookie') === 'set') return { state, set: true };
  const error = params.get('error');
  if (error !== null && !params.has('code')) {
    return {
      state,
      set: false,
      error: new NativeAuthError(error, params.get('error_description') ?? 'Keycloak did not set the SSO cookie'),
    };
  }
  return undefined;
}

/**
 * Posts `fields` to `action` as a form navigation of `target` (`_self` for the page itself, or a
 * window name). A form POST, not a link: the browser then sends the page's `Origin`, which Keycloak
 * checks (spec/22 §6.3).
 */
export function submitForm(action: string, fields: [string, string][], target = '_self'): void {
  const form = document.createElement('form');
  form.method = 'post';
  form.action = action;
  form.target = target;
  form.style.display = 'none';
  for (const [name, value] of fields) {
    const input = document.createElement('input');
    input.type = 'hidden';
    input.name = name;
    input.value = value;
    form.appendChild(input);
  }
  document.body.appendChild(form);
  form.submit();
  form.remove();
}
