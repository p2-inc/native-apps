import {
  computed,
  inject,
  onScopeDispose,
  provide,
  ref,
  shallowRef,
  type App,
  type InjectionKey,
  type Plugin,
  type Ref,
} from 'vue';
import { defaultLoginStrings, idTokenClaims, type Credentials, type KeycloakWeb, type LoginStrings } from '@p2-inc/keycloak-web';

export interface KeycloakVueOptions {
  /**
   * Restore the stored session (and finish a full-page browser fallback that returned here) once,
   * when the plugin is installed or the subtree is provided. Default `true`; `false` when the app
   * already did (for example through `configure` from `@p2-inc/keycloak-elements`).
   */
  restore?: boolean;
  /** Called with the outcome of restoring the session (`undefined`: nobody signed in). */
  onRestored?: (credentials: Credentials | undefined) => void;
  /**
   * Replaces some or all default strings of the components that read them
   * (`@p2-inc/keycloak-web-vue-components`), like `KeycloakProvider`'s `strings` in React.
   */
  strings?: Partial<LoginStrings>;
}

export interface KeycloakState {
  kc: KeycloakWeb;
  /** The signed-in user's credentials in memory; `undefined` when signed out or still restoring. */
  credentials: Readonly<Ref<Credentials | undefined>>;
  isAuthenticated: Readonly<Ref<boolean>>;
  /** `true` while the stored session is being restored. */
  restoring: Readonly<Ref<boolean>>;
  /** Unverified ID token claims of the signed-in user, for display. */
  user: Readonly<Ref<Record<string, unknown> | undefined>>;
  signOut: () => Promise<void>;
  /** The default strings with the plugin's (or `provideKeycloak`'s) `strings` option applied. */
  strings: LoginStrings;
}

interface Provided {
  kc: KeycloakWeb;
  credentials: Ref<Credentials | undefined>;
  restoring: Ref<boolean>;
  strings: LoginStrings;
}

const KEYCLOAK: InjectionKey<Provided> = Symbol('@p2-inc/keycloak-web-vue');

/** Tracks the credentials manager and restores the session once; `stop` unsubscribes. */
function track(kc: KeycloakWeb, options: KeycloakVueOptions): { provided: Provided; stop: () => void } {
  const manager = kc.credentialsManager();
  const restore = options.restore ?? true;
  const credentials = shallowRef<Credentials | undefined>(manager.snapshot);
  const restoring = ref(restore);
  const unsubscribe = manager.subscribe(() => {
    credentials.value = manager.snapshot;
  });
  let active = true;
  if (restore) {
    void restoreSession(kc).then((restored) => {
      if (!active) return;
      credentials.value = manager.snapshot;
      restoring.value = false;
      options.onRestored?.(restored);
    });
  }
  return {
    provided: { kc, credentials, restoring, strings: { ...defaultLoginStrings, ...options.strings } },
    stop: () => {
      active = false;
      unsubscribe();
    },
  };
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

/**
 * A Vue plugin that makes a `KeycloakWeb` instance and the signed-in state available to
 * {@link useKeycloak} in every component, and restores the stored session once on install.
 *
 * ```ts
 * createApp(App).use(createKeycloak(kc)).mount('#app');
 * ```
 */
export function createKeycloak(kc: KeycloakWeb, options: KeycloakVueOptions = {}): Plugin {
  return {
    install(app: App) {
      const { provided, stop } = track(kc, options);
      app.provide(KEYCLOAK, provided);
      // `app.onUnmount` is Vue 3.5+; wrap `unmount` on older versions.
      const withOnUnmount = app as App & { onUnmount?: (cleanup: () => void) => void };
      if (typeof withOnUnmount.onUnmount === 'function') {
        withOnUnmount.onUnmount(stop);
      } else {
        const unmount = app.unmount.bind(app);
        app.unmount = () => {
          stop();
          unmount();
        };
      }
    },
  };
}

/**
 * Provides a `KeycloakWeb` instance to the calling component's subtree instead of app-wide (call it
 * in `setup`). Restores the session like {@link createKeycloak} and stops tracking when the
 * component unmounts.
 */
export function provideKeycloak(kc: KeycloakWeb, options: KeycloakVueOptions = {}): void {
  const { provided, stop } = track(kc, options);
  provide(KEYCLOAK, provided);
  onScopeDispose(stop);
}

/**
 * The SDK instance and the signed-in state as read-only refs, updated on sign-in, refresh and
 * sign-out (all tabs). Needs {@link createKeycloak} installed or {@link provideKeycloak} above.
 */
export function useKeycloak(): KeycloakState {
  const provided = inject(KEYCLOAK, undefined);
  if (provided === undefined) {
    throw new Error('useKeycloak() needs app.use(createKeycloak(kc)), or provideKeycloak(kc) in a parent component');
  }
  const { kc } = provided;
  const credentials = computed(() => provided.credentials.value);
  return {
    kc,
    credentials,
    isAuthenticated: computed(() => credentials.value !== undefined),
    restoring: computed(() => provided.restoring.value),
    user: computed(() => (credentials.value === undefined ? undefined : idTokenClaims(credentials.value))),
    signOut: () => kc.signOut(),
    strings: provided.strings,
  };
}
