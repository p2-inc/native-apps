import { LitElement, type PropertyValues } from 'lit';
import type { Credentials, KeycloakWeb, LoginStrings } from '@p2-inc/keycloak-web';
import { defaultLoginStrings } from '@p2-inc/keycloak-web';
import { elementsState, subscribeElements } from './config';

let nextId = 0;

/**
 * What every `kc-*` element shares. They render into the light DOM (no shadow root): password
 * managers, autofill, passkey autofill and `<label for>` all need the inputs in the document, and
 * the page's own CSS reaches every part. Style them through the `data-kc-part` attributes (the same
 * hooks as the React components) and the `--kc-*` custom properties of the default theme.
 */
export class KcElement extends LitElement {
  static override properties = {
    kc: { attribute: false },
    strings: { attribute: false },
    heading: { type: String },
    theme: { type: String },
    unstyled: { type: Boolean },
  };

  /** The instance to use; default the one passed to `configure()`. */
  declare kc: KeycloakWeb | undefined;
  /** Replaces some default strings for this element only. */
  declare strings: Partial<LoginStrings> | undefined;
  /** The heading; default the element's own ("Sign in", "Personal info"…). */
  declare heading: string | undefined;
  /** `auto` (default, follows `prefers-color-scheme`), `light` or `dark`. */
  declare theme: string | undefined;
  /** Leaves out the default theme: only the `data-kc-part` hooks remain. */
  declare unstyled: boolean;

  /** Signed-in credentials of the instance in use, re-rendering on sign-in, refresh and sign-out (all tabs). */
  protected credentials: Credentials | undefined;
  private unsubscribeConfig: (() => void) | undefined;
  private unsubscribeCredentials: (() => void) | undefined;
  private subscribed: KeycloakWeb | undefined;
  private readonly idPrefix = `kc${++nextId}`;

  constructor() {
    super();
    this.unstyled = false;
  }

  protected override createRenderRoot(): HTMLElement {
    return this;
  }

  /** The instance in use: the `kc` property, else the configured one. */
  get instance(): KeycloakWeb | undefined {
    return this.kc ?? elementsState()?.kc;
  }

  /** The configured strings merged with this element's. */
  get text(): LoginStrings {
    return { ...(elementsState()?.strings ?? defaultLoginStrings), ...this.strings };
  }

  /** `true` while the configured session is being restored (never for an element with its own `kc`). */
  get restoring(): boolean {
    return this.kc === undefined && (elementsState()?.restoring ?? true);
  }

  get isAuthenticated(): boolean {
    return this.credentials !== undefined;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    this.unsubscribeConfig = subscribeElements(() => {
      this.bindInstance();
      this.requestUpdate();
      this.instanceChanged();
    });
    this.bindInstance();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.unsubscribeConfig?.();
    this.unsubscribeConfig = undefined;
    this.unsubscribeCredentials?.();
    this.unsubscribeCredentials = undefined;
    this.subscribed = undefined;
  }

  protected override willUpdate(changed: PropertyValues): void {
    if (changed.has('kc')) {
      this.bindInstance();
      this.instanceChanged();
    }
  }

  /** Called when the instance in use or the configuration changed (after connecting too). */
  protected instanceChanged(): void {}

  /** Called when the signed-in state changed (signed in or out; not on a refresh). */
  protected authChanged(): void {}

  private bindInstance(): void {
    const kc = this.instance;
    if (kc === this.subscribed) return;
    this.unsubscribeCredentials?.();
    this.subscribed = kc;
    if (kc === undefined) {
      this.setCredentials(undefined);
      return;
    }
    const manager = kc.credentialsManager();
    this.setCredentials(manager.snapshot);
    this.unsubscribeCredentials = manager.subscribe(() => this.setCredentials(manager.snapshot));
  }

  private setCredentials(credentials: Credentials | undefined): void {
    const wasIn = this.credentials !== undefined;
    this.credentials = credentials;
    this.requestUpdate();
    if (wasIn !== (credentials !== undefined)) this.authChanged();
  }

  /** `data-kc-theme` for the root: the theme, or nothing with `unstyled`. */
  protected get themeAttribute(): string | undefined {
    if (this.unstyled) return undefined;
    return this.theme === 'light' || this.theme === 'dark' ? this.theme : 'auto';
  }

  /** An id unique on the page, for `<label for>` and `aria-describedby`. */
  protected id_(name: string): string {
    return `${this.idPrefix}-${name}`;
  }

  /** Dispatches a bubbling, composed `CustomEvent`. */
  protected emit<T>(type: string, detail: T): void {
    this.dispatchEvent(new CustomEvent<T>(type, { detail, bubbles: true, composed: true }));
  }
}
