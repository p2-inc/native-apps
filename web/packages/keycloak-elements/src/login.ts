import { html, nothing, type PropertyValues, type TemplateResult } from 'lit';
import { ifDefined } from 'lit/directives/if-defined.js';
import {
  alternativeChallenges,
  errorMessage,
  failureMessage,
  showsAccountLinks,
  LoginController,
  millisUntil,
  type ChallengeAnswer,
  type LoginControllerOptions,
  type LoginParameters,
  type LoginResult,
  type LoginState,
  type KeycloakWeb,
} from '@p2-inc/keycloak-web';
import { KcElement } from './base';
import { defaultChallengeRenderers, type ChallengeContext, type ChallengeRenderers } from './challenges';

/**
 * The login UI shared by `<kc-sign-in>`, `<kc-step-up>`, `<kc-required-action>`… : one
 * `LoginController` per element, started when the element is connected and configured, disposed
 * when it is removed. Fires `kc-result` (`detail`: the `LoginResult`) once; authorized credentials
 * are already stored then.
 */
export abstract class KcLoginElement extends KcElement {
  static override properties = {
    ...KcElement.properties,
    parameters: { attribute: false },
    renderers: { attribute: false },
    autoSelectPasskey: { type: Boolean, attribute: 'auto-select-passkey' },
    noPasskeyAutofill: { type: Boolean, attribute: 'no-passkey-autofill' },
  };

  /** Extra authorization parameters (scope, ui_locales, acr_values…). */
  declare parameters: LoginParameters | undefined;
  /** Replaces the default template of some challenge types. */
  declare renderers: Partial<ChallengeRenderers> | undefined;
  /** Run the passkey prompt as soon as a passkey is offered. */
  declare autoSelectPasskey: boolean;
  /** Don't offer discoverable passkeys in the username field's autofill. */
  declare noPasskeyAutofill: boolean;

  protected controller: LoginController | undefined;
  protected state: LoginState | undefined;
  private startedWith: KeycloakWeb | undefined;
  private unsubscribeController: (() => void) | undefined;
  private values: Record<string, string> = {};
  private challengeKey: string | undefined;
  private focusedKey: string | undefined;
  private tick: ReturnType<typeof setTimeout> | undefined;
  private ticking = false;

  constructor() {
    super();
    this.autoSelectPasskey = false;
    this.noPasskeyAutofill = false;
  }

  /** What to start. */
  protected abstract options(): LoginControllerOptions;

  /** Show the cancel button (step-ups and actions, not a login). */
  protected abstract get showCancel(): boolean;

  /** Properties whose change starts the flow over. */
  protected restartOn(): string[] {
    return ['parameters'];
  }

  /** Whether the element has what it needs to start (`<kc-required-action>` needs its alias). */
  protected canStart(): boolean {
    return true;
  }

  /** Starts the flow over (a new controller). */
  restart(): void {
    this.stop();
    this.begin();
  }

  override connectedCallback(): void {
    super.connectedCallback();
    // Start on the first update, not now: a script sets properties right after adding the element.
    this.requestUpdate();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.stop();
  }

  protected override instanceChanged(): void {
    this.requestUpdate();
  }

  protected override willUpdate(changed: PropertyValues): void {
    super.willUpdate(changed);
    if (!this.isConnected) return;
    if (this.controller === undefined) this.begin();
    else if (this.startedWith !== this.instance || this.restartOn().some((p) => changed.has(p))) this.restart();
  }

  private begin(): void {
    const kc = this.instance;
    if (kc === undefined || !this.canStart()) return;
    this.startedWith = kc;
    const controller = new LoginController(kc, {
      ...this.options(),
      autoSelectPasskey: this.autoSelectPasskey,
      passkeyAutofill: !this.noPasskeyAutofill,
      onResult: (result: LoginResult) => this.emit('kc-result', result),
    });
    this.controller = controller;
    this.state = controller.state;
    this.unsubscribeController = controller.subscribe(() => {
      this.state = controller.state;
      this.requestUpdate();
    });
    void controller.start();
    controller.resume();
    this.requestUpdate();
  }

  private stop(): void {
    this.unsubscribeController?.();
    this.unsubscribeController = undefined;
    this.controller?.dispose();
    this.controller = undefined;
    this.state = undefined;
    this.values = {};
    this.challengeKey = undefined;
    this.focusedKey = undefined;
    clearTimeout(this.tick);
  }

  protected defaultHeading(): string {
    return this.text.signIn;
  }

  /** The `heading` attribute, else the default. */
  protected headingText(): string {
    return this.heading ?? this.defaultHeading();
  }

  protected override render(): TemplateResult | typeof nothing {
    const controller = this.controller;
    const state = this.state;
    if (controller === undefined || state === undefined) return nothing;
    const strings = this.text;
    const phase = state.phase;
    this.ticking = false;

    let challengeView: TemplateResult | typeof nothing = nothing;
    if (phase.kind === 'challenges') {
      const key = `${phase.selected.id}:${phase.selected.wireType}`;
      if (key !== this.challengeKey) {
        this.challengeKey = key;
        this.values = {};
      }
      const submit = (answer: ChallengeAnswer) => {
        const current = controller.state.phase;
        return current.kind === 'challenges' ? controller.submit(answer, current.selected) : Promise.resolve();
      };
      const ctx: ChallengeContext = {
        challenge: phase.selected as ChallengeContext['challenge'],
        challenges: phase.challenges,
        context: phase.context,
        controller,
        strings,
        isSubmitting: state.isSubmitting,
        verifying: state.verifying === true,
        submit,
        value: (name, initial = '') => this.values[name] ?? initial,
        setValue: (name, value) => {
          this.values = { ...this.values, [name]: value };
          this.requestUpdate();
        },
        id: (name) => this.id_(name),
        countdown: (instant) => {
          const seconds = Math.ceil(millisUntil(instant, Date.now()) / 1000);
          if (seconds > 0) this.ticking = true;
          return Math.max(seconds, 0);
        },
      };
      const renderer = (this.renderers?.[phase.selected.type] ?? defaultChallengeRenderers[phase.selected.type]) as (
        ctx: ChallengeContext
      ) => TemplateResult;
      challengeView = renderer(ctx);
    }

    const alternatives = alternativeChallenges(phase);
    const name = phase.kind === 'challenges' ? (phase.context.displayName ?? phase.context.username) : undefined;
    const failure = failureMessage(strings, phase);
    const cancel =
      this.showCancel && phase.kind !== 'finished' && !(phase.kind === 'challenges' && phase.selected.skippable);
    return html`<div
        data-kc-root=""
        data-kc-theme=${ifDefined(this.themeAttribute)}
        data-kc-phase=${phase.kind}
        data-kc-submitting=${ifDefined(state.isSubmitting ? '' : undefined)}
        aria-busy=${state.isSubmitting ? 'true' : 'false'}
      >
        <div data-kc-part="header">
          <h2 data-kc-part="title">${this.headingText()}</h2>
          ${name ? html`<p data-kc-part="subtitle">${strings.signingInAs(name)}</p>` : nothing}
        </div>
        ${state.messageCode
          ? html`<p data-kc-part="message" role="alert">${errorMessage(strings, state.messageCode, state.message)}</p>`
          : nothing}
        ${phase.kind === 'starting' ? html`<p data-kc-part="status">${strings.contactingServer}</p>` : nothing}
        ${failure !== undefined
          ? html`<div data-kc-part="failure">
              <p data-kc-part="message" role="alert">${failure}</p>
              <button data-kc-part="submit" data-kc-action="retry" type="button" @click=${() => void controller.restart()}>${strings.retry}</button>
            </div>`
          : nothing}
        ${challengeView}
        ${phase.kind === 'redirectToWeb'
          ? html`<div data-kc-part="form" data-kc-challenge="redirect_to_web">
              <p data-kc-part="description">${strings.completeInPopup}</p>
              <button data-kc-part="submit" type="button" ?disabled=${state.isSubmitting} @click=${() => void controller.openBrowser()}>
                ${strings.openWindow}
              </button>
            </div>`
          : nothing}
        ${alternatives.length > 0
          ? html`<div data-kc-part="alternatives" role="group" aria-label=${strings.tryAnotherWay}>
              <p data-kc-part="alternatives-title">${strings.tryAnotherWay}</p>
              ${alternatives.map(
                (c) => html`<button
                  data-kc-part="alternative"
                  data-kc-challenge=${c.wireType}
                  type="button"
                  ?disabled=${state.isSubmitting}
                  @click=${() => controller.select(c)}
                >
                  ${c.label ?? strings.alternative(c.wireType)}
                </button>`
              )}
            </div>`
          : nothing}
        ${cancel ? html`<button data-kc-part="cancel" type="button" @click=${() => void controller.cancel()}>${strings.cancel}</button>` : nothing}
        ${this.renderFooter()}
      </div>`;
  }

  /** Below the flow, inside the root (`<kc-sign-in>`'s links). */
  protected renderFooter(): TemplateResult | typeof nothing {
    return nothing;
  }

  protected override updated(changed: PropertyValues): void {
    super.updated(changed);
    // Focus the first field of a new challenge (`autofocus` only works on page load).
    if (this.challengeKey !== undefined && this.challengeKey !== this.focusedKey) {
      const target = this.querySelector<HTMLElement>('[autofocus]');
      if (target !== null && !target.hasAttribute('disabled')) {
        this.focusedKey = this.challengeKey;
        target.focus();
      }
    }
    clearTimeout(this.tick);
    if (this.ticking) this.tick = setTimeout(() => this.requestUpdate(), 1000);
  }
}

/**
 * `<kc-sign-in>`: the sign-in UI with the styled default. Renders the flow Keycloak sends; change
 * the flow in the admin console and this follows without a release. Offers "Create an account" and
 * "Forgot password?" when the realm allows them (`no-links` hides them) and switches in place.
 */
export class KcSignIn extends KcLoginElement {
  static override properties = {
    ...KcLoginElement.properties,
    noLinks: { type: Boolean, attribute: 'no-links' },
    view: { type: String },
  };

  /** Hide the "Create an account" and "Forgot password?" links. */
  declare noLinks: boolean;
  /** `login` (default), `registration` or `resetPassword`; the links switch it. */
  declare view: 'login' | 'registration' | 'resetPassword';
  private flows: string[] = ['login'];

  constructor() {
    super();
    this.noLinks = false;
    this.view = 'login';
  }

  protected override restartOn(): string[] {
    return ['parameters', 'view'];
  }

  protected override get showCancel(): boolean {
    return false;
  }

  protected override options(): LoginControllerOptions {
    const parameters = this.parameters;
    return { mode: { kind: this.view, ...(parameters && { parameters }) } };
  }

  protected override instanceChanged(): void {
    super.instanceChanged();
    this.instance
      ?.metadata()
      .then((m) => {
        this.flows = m.flowsSupported;
        this.requestUpdate();
      })
      .catch(() => {});
  }

  override connectedCallback(): void {
    super.connectedCallback();
    this.instanceChanged();
  }

  protected override defaultHeading(): string {
    if (this.view === 'registration') return this.text.signUpTitle;
    if (this.view === 'resetPassword') return this.text.resetPasswordTitle;
    return this.text.signIn;
  }

  protected override headingText(): string {
    // The heading attribute is the sign-in's; registration and reset have their own.
    return this.view === 'login' ? super.headingText() : this.defaultHeading();
  }

  protected override renderFooter(): TemplateResult | typeof nothing {
    if (this.noLinks) return nothing;
    // On the screens that identify the user; not while choosing an organization or waiting for a link.
    if (this.view === 'login' && (this.state === undefined || !showsAccountLinks(this.state.phase))) return nothing;
    const strings = this.text;
    const link = (name: string, label: string, view: KcSignIn['view']) =>
      html`<button data-kc-part="link" data-kc-link=${name} type="button" @click=${() => (this.view = view)}>${label}</button>`;
    return html`<div data-kc-part="links">
      ${this.view === 'login' && this.flows.includes('reset_credentials') ? link('reset-password', strings.forgotPassword, 'resetPassword') : nothing}
      ${this.view === 'login' && this.flows.includes('registration') ? link('sign-up', strings.createAccount, 'registration') : nothing}
      ${this.view !== 'login' ? link('sign-in', strings.backToSignIn, 'login') : nothing}
    </div>`;
  }
}

/** `<kc-sign-up>`: new-user registration on its own (the realm's user profile and a password). */
export class KcSignUp extends KcLoginElement {
  protected override get showCancel(): boolean {
    return false;
  }

  protected override options(): LoginControllerOptions {
    return { mode: { kind: 'registration', ...(this.parameters && { parameters: this.parameters }) } };
  }

  protected override defaultHeading(): string {
    return this.text.signUpTitle;
  }
}

/** `<kc-reset-password>`: "forgot password" on its own (username or email, an emailed code, a new password). */
export class KcResetPassword extends KcLoginElement {
  protected override get showCancel(): boolean {
    return false;
  }

  protected override options(): LoginControllerOptions {
    return { mode: { kind: 'resetPassword', ...(this.parameters && { parameters: this.parameters }) } };
  }

  protected override defaultHeading(): string {
    return this.text.resetPasswordTitle;
  }
}

/**
 * `<kc-step-up acr-values="2">` or `<kc-step-up max-age="0">`: a step-up inside the current session,
 * asking only for what `acr-values` still needs, or every factor again with `max-age="0"`.
 */
export class KcStepUp extends KcLoginElement {
  static override properties = {
    ...KcLoginElement.properties,
    acrValues: { type: String, attribute: 'acr-values' },
    maxAge: { type: Number, attribute: 'max-age' },
    hideCancel: { type: Boolean, attribute: 'hide-cancel' },
  };

  declare acrValues: string | undefined;
  declare maxAge: number | undefined;
  declare hideCancel: boolean;

  constructor() {
    super();
    this.hideCancel = false;
  }

  protected override restartOn(): string[] {
    return ['parameters', 'acrValues', 'maxAge'];
  }

  protected override get showCancel(): boolean {
    return !this.hideCancel;
  }

  protected override options(): LoginControllerOptions {
    const parameters: LoginParameters = {
      ...this.parameters,
      ...(this.acrValues !== undefined && { acrValues: this.acrValues }),
      ...(this.maxAge !== undefined && { maxAge: this.maxAge }),
    };
    return { mode: { kind: 'stepUp', parameters } };
  }
}

/**
 * `<kc-required-action alias="UPDATE_PASSWORD">`: an application-initiated action (`VERIFY_EMAIL`,
 * `webauthn-register-passwordless`, `phasetwo-configure-pin`…). The user proves who they are first
 * when the last authentication is too old; `kc-result` carries `kcActionStatus`.
 */
export class KcRequiredAction extends KcLoginElement {
  static override properties = {
    ...KcLoginElement.properties,
    alias: { type: String },
    hideCancel: { type: Boolean, attribute: 'hide-cancel' },
  };

  declare alias: string;
  declare hideCancel: boolean;

  constructor() {
    super();
    this.alias = '';
    this.hideCancel = false;
  }

  protected override restartOn(): string[] {
    return ['parameters', 'alias'];
  }

  protected override get showCancel(): boolean {
    return !this.hideCancel;
  }

  protected override options(): LoginControllerOptions {
    return { mode: { kind: 'requiredAction', alias: this.alias, ...(this.parameters && { parameters: this.parameters }) } };
  }

  protected override canStart(): boolean {
    // `document.createElement` connects before a script sets the alias.
    return this.alias !== '';
  }
}
