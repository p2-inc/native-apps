import {
  defaultLoginStrings,
  KeycloakWeb,
  type Credentials,
  type KeycloakWebOptions,
  type LoginStrings,
} from '@p2-inc/keycloak-web';
import { installStepUpDialog } from './stepUpDialog';
import { injectTheme } from './theme';

export interface ElementsOptions {
  /** Replaces some or all default strings of every element. */
  strings?: Partial<LoginStrings>;
  /** Add the default theme to the document. Default `true`; `false` when you link `theme.css` or style everything yourself. */
  injectStyles?: boolean;
  /**
   * Show a step-up dialog when `kc.fetch` meets an RFC 9470 challenge, then retry the request.
   * Default `true`; `false` when the app sets its own handler (`kc.setStepUpHandler`).
   */
  stepUpDialog?: boolean;
  /**
   * Restore the stored session (and finish a full-page browser fallback that returned here) once,
   * now. Default `true`; `false` when the app already did.
   */
  restore?: boolean;
}

/** What every element reads: the instance, the strings and whether the session is still being restored. */
export interface ElementsState {
  kc: KeycloakWeb;
  strings: LoginStrings;
  /** `true` until the stored session (if any) has been restored or found gone. */
  restoring: boolean;
}

let state: ElementsState | undefined;
const listeners = new Set<() => void>();
let waiting: ((kc: KeycloakWeb) => void)[] = [];

/**
 * Connects the elements to Keycloak: every `kc-*` element on the page uses this instance (an
 * element's own `kc` property overrides it). Restores the stored session, adds the default theme
 * and the step-up dialog unless told not to. Returns the instance; call it again to replace it.
 *
 * ```js
 * import { configure } from '@p2-inc/keycloak-elements';
 * const kc = configure({ issuer: 'https://auth.example.com/realms/acme', clientId: 'web' });
 * ```
 */
export function configure(kcOrOptions: KeycloakWeb | KeycloakWebOptions, options: ElementsOptions = {}): KeycloakWeb {
  const kc = kcOrOptions instanceof KeycloakWeb ? kcOrOptions : KeycloakWeb.configure(kcOrOptions);
  const restore = options.restore ?? true;
  const current: ElementsState = { kc, strings: { ...defaultLoginStrings, ...options.strings }, restoring: restore };
  state = current;
  if ((options.injectStyles ?? true) && typeof document !== 'undefined') injectTheme(document);
  if (options.stepUpDialog ?? true) installStepUpDialog(kc);
  const resolved = waiting;
  waiting = [];
  for (const resolve of resolved) resolve(kc);
  notify();
  if (restore) {
    void restoreSession(kc).then((credentials) => {
      if (state !== current) return;
      state = { ...current, restoring: false };
      notify();
      if (typeof document !== 'undefined') {
        document.dispatchEvent(new CustomEvent('kc-restored', { detail: { credentials } }));
      }
    });
  }
  return kc;
}

async function restoreSession(kc: KeycloakWeb): Promise<Credentials | undefined> {
  try {
    const callback = await kc.handleRedirectCallback();
    if (callback !== undefined) {
      window.history.replaceState(null, '', callback.returnTo);
      return callback.credentials;
    }
    return await kc.restore();
  } catch {
    return undefined;
  }
}

/** The configured state; `undefined` before {@link configure}. */
export function elementsState(): ElementsState | undefined {
  return state;
}

/** The configured instance, once {@link configure} was called (resolves at once if it was). */
export function keycloak(): Promise<KeycloakWeb> {
  if (state !== undefined) return Promise.resolve(state.kc);
  return new Promise((resolve) => waiting.push(resolve));
}

/** Calls `listener` when the configuration changes (configured, replaced, session restored). */
export function subscribeElements(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function notify(): void {
  for (const listener of [...listeners]) listener();
}
