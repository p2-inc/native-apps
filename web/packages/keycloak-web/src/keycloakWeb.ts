import { AccountClient, OrganizationsClient } from './account';
import { CredentialsManager } from './credentials';
import { DPoPSigner, type DPoPMode } from './dpop';
import { NativeAuthError, NativeAuthErrorCode } from './errors';
import { generatePkce, NativeLoginFlow, type FlowStep, type LoginParameters } from './flow';
import { MetadataClient, type NativeAuthMetadata } from './metadata';
import type { Challenge } from './model';
import {
  BrowserPasskeyPlatform,
  PasskeyRegistrationClient,
  type PasskeyPlatform,
  type RegisteredPasskey,
} from './passkeys';
import {
  SSO_COOKIE_CROSS_SITE_BLOCKED,
  SsoCookie,
  ssoCookieState,
  submitForm,
  parseSsoCookieCallback,
  type SsoCookieMode,
  type SsoCookieResult,
} from './ssoCookie';
import { IndexedDBStore, MemoryStore, type KeyValueStore } from './storage';
import { accessTokenClaims, authorizationScheme, idTokenClaims, isDPoPBound, Tokens, type Credentials } from './tokens';
import {
  FetchTransport,
  ObservingTransport,
  type FlowLogEntry,
  type Transport,
} from './transport';
import { PopupPresenter, WebFallback, type WebAuthenticationPresenter } from './webFallback';

export interface KeycloakWebOptions {
  /** The realm issuer, e.g. `https://auth.example.com/realms/acme`. */
  issuer: string;
  clientId: string;
  /** Default `automatic`: DPoP proofs on every request, with a non-extractable WebCrypto key. */
  dpop?: DPoPMode;
  /**
   * Where the DPoP key and the refresh token live. Default `indexeddb` (a reload keeps the session);
   * `memory` signs the user out on reload. IndexedDB failures fall back to memory with a warning.
   */
  storage?: 'indexeddb' | 'memory' | KeyValueStore;
  /** Replaces `fetch` (tests, custom pinning). */
  transport?: Transport;
  /** The passkey platform; default `navigator.credentials`. */
  passkeyPlatform?: PasskeyPlatform;
  /** How `redirect_to_web` steps open Keycloak's pages; default a popup. */
  webPresenter?: WebAuthenticationPresenter;
  /** Receives one entry per request, without bodies (diagnostics). */
  onRequest?: (entry: FlowLogEntry) => void;
  /** Receives warnings (storage fallbacks, failed server logout). Default `console.warn`. */
  onWarning?: (message: string) => void;
  /**
   * Called when a resource server answers `kc.fetch` with RFC 9470 `insufficient_user_authentication`.
   * Run a step-up (for example `<StepUpDialog>`) and resolve `true` once it succeeded; `kc.fetch`
   * then retries the request once. Without a handler the call fails with `step_up_required`.
   */
  onStepUpRequired?: (request: StepUpRequest) => Promise<boolean>;
  /**
   * Sets Keycloak's browser SSO cookie for the signed-in session, so the user is also signed in to the
   * realm's other apps, the account console and the browser fallback (spec/22 §6). Needs the client
   * setting `native-auth.web-sso-cookie=true`. Default `off`; `fetch` is the recommended mode (no
   * navigation; needs Keycloak on a custom domain that shares the app's registrable domain). See
   * `SsoCookieMode`.
   */
  ssoCookie?: SsoCookieMode;
  /**
   * Receives the outcome each time the SDK sets (or fails to set) the SSO cookie: after a login, from
   * `setSsoCookie()`, and on the return of a `redirect`. On `refused` nothing navigates: offer
   * `setSsoCookie({ mode: 'popup' })` behind a button if the app wants the browser signed in anyway.
   */
  onSsoCookie?: (result: SsoCookieResult) => void;
  metadataCacheTtlMs?: number;
}

/** Options of `KeycloakWeb.setSsoCookie`. */
export interface SetSsoCookieOptions {
  /**
   * Default `fetch`: a background request, no navigation. `popup` (call it from a click) and
   * `redirect` are for deployments where Keycloak is not on the app's site (`cross_site_blocked`).
   */
  mode?: 'fetch' | 'redirect' | 'popup';
  /** `redirect` only: the URL to come back to; default the current one. */
  returnTo?: string;
}

/** What a resource server asked for (RFC 9470). */
export interface StepUpRequest {
  acrValues?: string;
  maxAge?: number;
  /** The request that was refused. */
  url: string;
  method: string;
}

/**
 * The configured SDK instance (spec/05 §2), one per issuer + client: login, step-up, the
 * credentials, passkeys, the browser fallback and authenticated requests.
 */
export class KeycloakWeb {
  readonly issuer: string;
  readonly clientId: string;
  readonly transport: Transport;
  readonly store: KeyValueStore;
  readonly metadataClient: MetadataClient;
  readonly dpopSigner: DPoPSigner | undefined;
  readonly tokens: Tokens;
  private readonly credentials: CredentialsManager;
  private readonly passkeyPlatform: PasskeyPlatform;
  readonly presenter: WebAuthenticationPresenter;
  private readonly warn: (message: string) => void;
  private stepUpHandler: ((request: StepUpRequest) => Promise<boolean>) | undefined;
  /** The SSO cookie session's mode (spec/22 §6). */
  readonly ssoCookieMode: SsoCookieMode;
  private readonly sso: SsoCookie;
  private readonly ssoCookieListener: ((result: SsoCookieResult) => void) | undefined;

  private constructor(options: KeycloakWebOptions) {
    this.issuer = options.issuer.replace(/\/+$/, '');
    this.clientId = options.clientId;
    this.warn = options.onWarning ?? ((m) => console.warn(`[keycloak-web] ${m}`));
    this.transport = new ObservingTransport(options.transport ?? new FetchTransport(), options.onRequest);
    this.store = resolveStore(options.storage, this.warn);
    this.metadataClient = new MetadataClient(this.issuer, this.transport, options.metadataCacheTtlMs);
    this.dpopSigner =
      options.dpop === 'disabled' ? undefined : new DPoPSigner(this.store, this.scopedKey('dpop-key'), this.warn);
    this.tokens = new Tokens(this.clientId, this.issuer, this.metadataClient, this.transport, this.dpopSigner);
    this.credentials = new CredentialsManager(this.store, this.scopedKey('credentials'), this.tokens, this.warn);
    this.passkeyPlatform = options.passkeyPlatform ?? new BrowserPasskeyPlatform();
    this.presenter = options.webPresenter ?? new PopupPresenter();
    this.stepUpHandler = options.onStepUpRequired;
    this.ssoCookieMode = options.ssoCookie ?? 'off';
    this.ssoCookieListener = options.onSsoCookie;
    if (this.ssoCookieMode !== 'off' && options.dpop === 'disabled') {
      // spec/22 §6: Keycloak refuses an SSO cookie code for a session without DPoP unless the client
      // sets native-auth.web-sso-cookie-allow-without-dpop=true.
      this.warn('ssoCookie with dpop "disabled" needs the client setting native-auth.web-sso-cookie-allow-without-dpop=true');
    }
    this.sso = new SsoCookie(this.clientId, this.issuer, this.transport, this.dpopSigner, this.credentials);
  }

  static configure(options: KeycloakWebOptions): KeycloakWeb {
    return new KeycloakWeb(options);
  }

  /** A key under this instance's issuer + client scope in the store. */
  scopedKey(suffix: string): string {
    return `${this.issuer}|${this.clientId}|${suffix}`;
  }

  authentication(): Authentication {
    return new Authentication(this);
  }

  credentialsManager(): CredentialsManager {
    return this.credentials;
  }

  metadata(forceRefresh = false): Promise<NativeAuthMetadata> {
    return this.metadataClient.metadata(forceRefresh);
  }

  /** RFC 7638 thumbprint of the DPoP key (`jkt`); `undefined` when DPoP is disabled. */
  async dpopKeyThumbprint(): Promise<string | undefined> {
    return this.dpopSigner?.thumbprint();
  }

  /** Restores the session after a reload (a refresh with the stored refresh token). */
  restore(): Promise<Credentials | undefined> {
    return this.credentials.restore();
  }

  /**
   * Signs out: ends the Keycloak session, forgets the tokens and the DPoP key. With the SSO cookie
   * session on, the whole Keycloak session ends, every app that joined it through the browser too.
   */
  async signOut(): Promise<void> {
    if (this.ssoCookieMode !== 'off') {
      try {
        await this.sso.logout();
      } catch (e) {
        this.warn(`Ending the browser session failed: ${String(e)}`);
      }
    }
    await this.credentials.logout();
    await this.dpopSigner?.reset();
  }

  /** Sets or replaces the RFC 9470 step-up handler (`KeycloakWebOptions.onStepUpRequired`). */
  setStepUpHandler(handler: ((request: StepUpRequest) => Promise<boolean>) | undefined): void {
    this.stepUpHandler = handler;
  }

  // Passkeys

  passkeyPlatformSupportsAutofill(): Promise<boolean> {
    return this.passkeyPlatform.supportsConditionalMediation();
  }

  /**
   * Runs the browser's passkey prompt for a `passkey` challenge and answers it. With `mediation:
   * 'conditional'` the passkeys appear in the username field's autofill instead (the input needs
   * `autocomplete="username webauthn"`); abort it with `signal` before another answer.
   */
  async usePasskey(
    flow: NativeLoginFlow,
    challenge: Challenge,
    options: { mediation?: 'conditional' | 'optional'; signal?: AbortSignal } = {}
  ): Promise<FlowStep> {
    if (challenge.type !== 'passkey' || challenge.params === undefined) {
      throw new NativeAuthError(NativeAuthErrorCode.unsupportedChallenge, 'Not a usable passkey challenge');
    }
    const assertion = await this.passkeyPlatform.assert(challenge.params, options);
    return flow.respond({ kind: 'passkey', assertion }, challenge);
  }

  /** Runs the browser's registration for a `passkey_registration` challenge and answers it. */
  async registerPasskeyOnChallenge(flow: NativeLoginFlow, challenge: Challenge, label?: string): Promise<FlowStep> {
    if (challenge.type !== 'passkey_registration' || challenge.params === undefined) {
      throw new NativeAuthError(NativeAuthErrorCode.unsupportedChallenge, 'Not a usable passkey_registration challenge');
    }
    const attestation = await this.passkeyPlatform.register(challenge.params);
    return flow.respond({ kind: 'passkeyRegistration', attestation, ...(label ? { label } : {}) }, challenge);
  }

  /**
   * Adds a passkey for the signed-in user (spec/03 §6). Errors: `insufficient_authorization` when
   * the login is older than the realm allows (step up with `error.authSession`, then retry),
   * `passkey_cancelled`.
   */
  async registerNewPasskey(label?: string): Promise<RegisteredPasskey> {
    const credentials = await this.credentials.credentials();
    const client = new PasskeyRegistrationClient(this.issuer, this.metadataClient, this.transport, this.dpopSigner);
    const options = await client.options(credentials);
    const attestation = await this.passkeyPlatform.register(options.params);
    return client.finish(credentials, options.registrationId, attestation, label);
  }

  // Browser fallback

  webFallback(): WebFallback {
    return new WebFallback(
      this.clientId,
      this.issuer,
      this.metadataClient,
      this.presenter,
      this.tokens,
      this.ssoCookieMode === 'off' ? undefined : this.sso,
      this.warn
    );
  }

  /**
   * After a full-page `redirect_to_web` (`webFallback().redirect`): exchanges the code on this URL,
   * stores the credentials and returns them; `undefined` when this page load is not a callback. Also
   * finishes the return of a `redirect`-mode SSO cookie navigation (`ssoCookie` in the result): the
   * session is restored from the stored refresh token.
   */
  async handleRedirectCallback(): Promise<
    { credentials: Credentials; kcActionStatus?: string; returnTo: string; ssoCookie?: 'set' | 'failed' } | undefined
  > {
    const sso = typeof window === 'undefined' ? undefined : this.sso.handleCallback(window.location.href);
    if (sso !== undefined) {
      this.report(
        sso.error === undefined
          ? { status: 'set', mode: 'redirect' }
          : { status: 'refused', mode: 'redirect', reason: sso.error.code, error: sso.error }
      );
      window.history.replaceState(null, '', sso.returnTo);
      const credentials = await this.credentials.restore();
      return credentials === undefined ? undefined : { credentials, returnTo: sso.returnTo, ssoCookie: sso.set ? 'set' : 'failed' };
    }
    const result = await this.webFallback().handleRedirectCallback();
    if (result !== undefined) await this.credentials.store(result.credentials);
    return result;
  }

  // SSO cookie session (spec/22 §6)

  /** The SSO cookie session's requests (one-time code, sign-out), for custom navigations. */
  ssoCookie(): SsoCookie {
    return this.sso;
  }

  /**
   * Sets Keycloak's browser SSO cookie for the signed-in session (spec/22 §6) and resolves with the
   * outcome, also reported to `onSsoCookie`. It never throws for an outcome: a refusal is a result.
   *
   * - `fetch` (default): mints a code, posts it with a credentialed background `fetch`, then asks
   *   Keycloak whether the browser kept the cookie. `refused` with `cross_site_blocked` means it did
   *   not (Keycloak is on another site than the app); nothing navigates.
   * - `popup`: opens the window before anything is awaited, so call it from a click handler; resolves
   *   once the popup reached the callback page.
   * - `redirect`: leaves the page and comes back to `returnTo` through the client's web fallback
   *   redirect URI, where `handleRedirectCallback()` reports the outcome; it never resolves.
   */
  async setSsoCookie(options: SetSsoCookieOptions = {}): Promise<SsoCookieResult> {
    const mode = options.mode ?? 'fetch';
    const popup = mode === 'popup' && this.presenter instanceof PopupPresenter ? this.presenter : undefined;
    if (mode === 'popup' && popup === undefined) {
      return this.refused(mode, new NativeAuthError(NativeAuthErrorCode.webFallbackFailed, 'The popup mode needs the default PopupPresenter'));
    }
    // Inside the click: the popup opens before the first await.
    popup?.prepare();
    let code;
    try {
      code = await this.sso.code();
    } catch (e) {
      popup?.discard();
      return this.refused(mode, e);
    }
    if (mode === 'fetch') {
      try {
        await this.sso.fetchCookie(code);
        const sid = this.sessionId();
        if (sid === undefined) throw new NativeAuthError(NativeAuthErrorCode.invalidResponse, 'The tokens carry no sid to confirm the SSO cookie with');
        if (!(await this.sso.status(sid))) {
          return this.report({ status: 'refused', mode, reason: SSO_COOKIE_CROSS_SITE_BLOCKED });
        }
      } catch (e) {
        return this.refused(mode, e);
      }
      return this.report({ status: 'set', mode });
    }
    const state = ssoCookieState();
    if (popup === undefined) {
      this.sso.rememberRedirect(state, options.returnTo ?? window.location.href);
      submitForm(code.cookieEndpoint, this.sso.fields(code, { state }));
      // The page is unloading.
      return new Promise<never>(() => {});
    }
    try {
      const callback = parseSsoCookieCallback(await popup.submit(code.cookieEndpoint, this.sso.fields(code, { state }), code.redirectUri));
      if (callback === undefined || callback.state !== state) {
        throw new NativeAuthError(NativeAuthErrorCode.invalidResponse, 'Unexpected return from the SSO cookie navigation');
      }
      if (callback.error !== undefined) throw callback.error;
    } catch (e) {
      return this.refused(mode, e);
    }
    return this.report({ status: 'set', mode });
  }

  /**
   * Called by `LoginController` after a login on this page: sets the SSO cookie as `ssoCookie` says.
   * `fetch` runs in the background; `redirect` needs a persistent store (the page reloads); `popup`
   * runs only while the login click still counts as user activation (otherwise the browser fallback or
   * `setSsoCookie()` sets it later). The outcome goes to `onSsoCookie`; the app's own session is not
   * affected.
   */
  async setSsoCookieAfterLogin(): Promise<void> {
    if (this.ssoCookieMode === 'off') return;
    if (this.ssoCookieMode === 'redirect' && this.store instanceof MemoryStore) {
      this.warn('ssoCookie "redirect" needs a persistent store (the page reloads); the SSO cookie was not set');
      return;
    }
    const activation = typeof navigator === 'undefined' ? undefined : (navigator as Navigator & { userActivation?: { isActive: boolean } }).userActivation;
    if (this.ssoCookieMode === 'popup' && activation?.isActive === false) return;
    await this.setSsoCookie({ mode: this.ssoCookieMode });
  }

  /** The user session id of the signed-in tokens (`sid`), which the status check compares with. */
  private sessionId(): string | undefined {
    const c = this.credentials.snapshot;
    if (c === undefined) return undefined;
    const sid = idTokenClaims(c)?.sid ?? accessTokenClaims(c)?.sid;
    return typeof sid === 'string' ? sid : undefined;
  }

  private refused(mode: 'fetch' | 'redirect' | 'popup', e: unknown): SsoCookieResult {
    const error = NativeAuthError.from(e);
    return this.report({ status: 'refused', mode, reason: error.code, error });
  }

  private report(result: SsoCookieResult): SsoCookieResult {
    if (result.status === 'refused') {
      this.warn(`The SSO cookie was not set (${result.mode}): ${result.reason}${result.error?.errorDescription ? ` ${result.error.errorDescription}` : ''}`);
    }
    try {
      this.ssoCookieListener?.(result);
    } catch (e) {
      this.warn(`onSsoCookie threw: ${String(e)}`);
    }
    return result;
  }

  // Authenticated requests

  /**
   * Headers for a request to a resource server: `Authorization: Bearer …`, or `Authorization: DPoP …`
   * plus a `DPoP` proof with `ath` when the tokens are bound (spec/03 §8).
   */
  async resourceRequestHeaders(method: string, url: string, credentials?: Credentials): Promise<Record<string, string>> {
    const c = credentials ?? (await this.credentials.credentials());
    const headers: Record<string, string> = { Authorization: `${authorizationScheme(c)} ${c.accessToken}` };
    if (isDPoPBound(c) && this.dpopSigner !== undefined) {
      headers.DPoP = await this.dpopSigner.proof(method, url, c.accessToken);
    }
    return headers;
  }

  /**
   * `fetch` with the user's token. Retries once after a refresh on `invalid_token`, once with a new
   * proof on `use_dpop_nonce`, and once after a step-up on RFC 9470 `insufficient_user_authentication`
   * when a step-up handler is set.
   */
  async fetch(input: string | URL, init: RequestInit = {}): Promise<Response> {
    const url = new URL(String(input), typeof window === 'undefined' ? undefined : window.location.href).toString();
    const method = (init.method ?? 'GET').toUpperCase();
    const send = async (credentials?: Credentials) => {
      const headers = new Headers(init.headers);
      for (const [name, value] of Object.entries(await this.resourceRequestHeaders(method, url, credentials))) {
        headers.set(name, value);
      }
      return globalThis.fetch(url, { ...init, method, headers });
    };
    let response = await send();
    if (response.status !== 401 && response.status !== 403) return response;
    const challenge = parseWwwAuthenticate(response.headers.get('www-authenticate'));
    if (challenge.error === 'use_dpop_nonce' && challenge.nonce === undefined) {
      const nonce = response.headers.get('dpop-nonce');
      if (nonce !== null) {
        this.dpopSigner?.setNonce(nonce, url);
        response = await send();
      }
    } else if (challenge.error === 'invalid_token') {
      const current = this.credentials.snapshot;
      if (current !== undefined) {
        // Force a refresh: the server no longer accepts this access token.
        await this.credentials.store({ ...current, expiresAt: 0 });
        response = await send(await this.credentials.credentials());
      }
    } else if (challenge.error === 'insufficient_user_authentication') {
      const request: StepUpRequest = {
        url,
        method,
        ...(challenge.acr_values !== undefined && { acrValues: challenge.acr_values }),
        ...(challenge.max_age !== undefined && { maxAge: Number(challenge.max_age) }),
      };
      const handler = this.stepUpHandler;
      if (handler === undefined || !(await handler(request))) {
        throw new NativeAuthError(
          NativeAuthErrorCode.stepUpRequired,
          challenge.error_description ?? 'The server requires a stronger authentication',
          { statusCode: response.status }
        );
      }
      response = await send();
    }
    return response;
  }

  /** Keycloak's account REST API for the signed-in user (profile, credentials, sessions). */
  account(): AccountClient {
    return new AccountClient(this);
  }

  /** The user's organizations, through Phase Two's keycloak-orgs extension. */
  organizations(): OrganizationsClient {
    return new OrganizationsClient(this);
  }

  /** Seconds since the user last authenticated (`auth_time` of the ID token), `undefined` when unknown. */
  authenticationAge(): number | undefined {
    const c = this.credentials.snapshot;
    const claims = c === undefined ? undefined : idTokenClaims(c) ?? accessTokenClaims(c);
    const authTime = typeof claims?.auth_time === 'number' ? claims.auth_time : undefined;
    return authTime === undefined ? undefined : Math.floor(Date.now() / 1000) - authTime;
  }
}

/** Entry point for logins, step-ups and application-initiated actions (spec/05 §2.2). */
export class Authentication {
  constructor(private readonly kc: KeycloakWeb) {}

  /** Creates a flow; nothing is sent until `start()`. */
  async startLogin(parameters: LoginParameters = {}): Promise<NativeLoginFlow> {
    return this.flow(parameters, undefined);
  }

  /**
   * Step-up inside the existing user session (spec/03 §5): the server skips the username step and
   * asks only for what the requested level still needs. Throws `credentials_not_found` when nobody
   * is signed in; the server answers `invalid_session` when the session has ended.
   */
  async stepUp(parameters: LoginParameters = {}, authSession?: string): Promise<NativeLoginFlow> {
    const session = authSession ?? (await this.kc.credentialsManager().authSession());
    if (session === undefined) {
      throw new NativeAuthError(
        NativeAuthErrorCode.credentialsNotFound,
        'No post-login auth_session is stored; log in first'
      );
    }
    return this.flow(parameters, session);
  }

  /**
   * Application-initiated action (spec/21): runs the required action `alias` for the signed-in user,
   * for example `UPDATE_PASSWORD` behind a "Change password" button. Drive it like a login; after
   * `authorized`, `flow.kcActionStatus` says whether it succeeded, was cancelled or could not run.
   */
  requiredAction(alias: string, parameters: LoginParameters = {}): Promise<NativeLoginFlow> {
    return this.stepUp({ ...parameters, kcAction: alias });
  }

  /**
   * Continues after an endpoint refused the token with `insufficient_authorization` and an
   * `auth_session` (for example `registerNewPasskey`): a step-up with that session and its `max_age`.
   */
  async continueAfterTokenChallenge(error: NativeAuthError, parameters: LoginParameters = {}): Promise<NativeLoginFlow> {
    if (error.authSession === undefined) {
      throw new NativeAuthError(
        NativeAuthErrorCode.reauthenticationRequired,
        'The server returned no auth_session; start a new login',
        { cause: error }
      );
    }
    const maxAge = parameters.maxAge ?? error.maxAge;
    return this.flow({ ...parameters, ...(maxAge !== undefined && { maxAge }) }, error.authSession);
  }

  private async flow(parameters: LoginParameters, stepUpSession: string | undefined): Promise<NativeLoginFlow> {
    return new NativeLoginFlow(
      this.kc.clientId,
      parameters,
      await generatePkce(),
      stepUpSession,
      this.kc.metadataClient,
      this.kc.transport,
      this.kc.dpopSigner,
      this.kc.tokens
    );
  }
}

function resolveStore(storage: KeycloakWebOptions['storage'], warn: (m: string) => void): KeyValueStore {
  if (storage === 'memory') return new MemoryStore();
  if (storage !== undefined && storage !== 'indexeddb') return storage;
  if (IndexedDBStore.isAvailable()) return new FallbackStore(new IndexedDBStore(), warn);
  warn('IndexedDB is unavailable; the session lives in memory and a reload signs the user out');
  return new MemoryStore();
}

/** IndexedDB that switches to memory for good after its first failure (private mode, blocked data). */
class FallbackStore implements KeyValueStore {
  private failed = false;
  private readonly memory = new MemoryStore();

  constructor(
    private readonly primary: KeyValueStore,
    private readonly warn: (m: string) => void
  ) {}

  async get<T>(key: string): Promise<T | undefined> {
    return this.call((s) => s.get<T>(key));
  }

  async set<T>(key: string, value: T): Promise<void> {
    return this.call((s) => s.set(key, value));
  }

  async remove(key: string): Promise<void> {
    return this.call((s) => s.remove(key));
  }

  private async call<R>(body: (store: KeyValueStore) => Promise<R>): Promise<R> {
    if (!this.failed) {
      try {
        return await body(this.primary);
      } catch (e) {
        this.failed = true;
        this.warn(`${String(e)}; using memory: a reload signs the user out`);
      }
    }
    return body(this.memory);
  }
}

/** Parses the parameters of a `WWW-Authenticate` header (Bearer or DPoP scheme). */
export function parseWwwAuthenticate(value: string | null): Record<string, string | undefined> {
  const result: Record<string, string | undefined> = {};
  if (value === null) return result;
  const pattern = /([a-zA-Z_][\w-]*)="((?:[^"\\]|\\.)*)"|([a-zA-Z_][\w-]*)=([^\s,]+)/g;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(value)) !== null) {
    const name = (match[1] ?? match[3])!;
    result[name] = (match[2]?.replace(/\\(.)/g, '$1') ?? match[4])!;
  }
  return result;
}
