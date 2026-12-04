import { html, nothing, type TemplateResult } from 'lit';
import { ifDefined } from 'lit/directives/if-defined.js';
import { live } from 'lit/directives/live.js';
import {
  attributeAutocomplete,
  attributeInputType,
  challengeError,
  errorMessage,
  isChallengeLocked,
  type Challenge,
  type ChallengeAnswer,
  type ChallengeOf,
  type ChallengeType,
  type FlowContext,
  type LoginController,
  type LoginStrings,
} from '@p2-inc/keycloak-web';

/** What every challenge template gets. */
export interface ChallengeContext<T extends ChallengeType = ChallengeType> {
  challenge: ChallengeOf<T>;
  /** The whole set, for templates that combine entries (a username field with a passkey button). */
  challenges: Challenge[];
  context: FlowContext;
  controller: LoginController;
  strings: LoginStrings;
  isSubmitting: boolean;
  /** The controller is solving a `captcha` puzzle (`LoginState.verifying`, spec/03 §4.22). */
  verifying?: boolean;
  submit: (answer: ChallengeAnswer) => Promise<void>;
  /** The value typed into `name` since this challenge appeared, else `initial`. */
  value: (name: string, initial?: string) => string;
  /** Records a typed value and re-renders. */
  setValue: (name: string, value: string) => void;
  /** An id unique on the page. */
  id: (name: string) => string;
  /** Seconds until `instant` (epoch ms), re-rendering every second while positive. */
  countdown: (instant: number | undefined) => number;
}

/** One template per challenge type; `element.renderers = { password: (ctx) => html`…` }` replaces one. */
export type ChallengeRenderers = { [T in ChallengeType]: (ctx: ChallengeContext<T>) => TemplateResult };

// ---------------------------------------------------------------------------------------------
// Building blocks, the same markup and `data-kc-part` hooks as the React components.

export interface FieldOptions {
  label: string;
  name: string;
  type?: string;
  autocomplete?: string;
  inputmode?: string;
  maxlength?: number;
  autofocus?: boolean;
  disabled?: boolean;
  error?: string | undefined;
  /** Defaults to the context's value of `name`. */
  value?: string;
  onInput?: (value: string) => void;
}

export function field(ctx: Pick<ChallengeContext, 'value' | 'setValue' | 'id'>, o: FieldOptions): TemplateResult {
  const id = ctx.id(o.name);
  const value = o.value ?? ctx.value(o.name);
  return html`<div data-kc-part="field" data-kc-field=${o.name} data-invalid=${ifDefined(o.error ? '' : undefined)}>
    <label data-kc-part="label" for=${id}>${o.label}</label>
    <input
      data-kc-part="input"
      id=${id}
      name=${o.name}
      type=${o.type ?? 'text'}
      .value=${live(value)}
      @input=${(e: Event) => (o.onInput ?? ((v: string) => ctx.setValue(o.name, v)))((e.target as HTMLInputElement).value)}
      autocomplete=${ifDefined(o.autocomplete)}
      inputmode=${ifDefined(o.inputmode)}
      maxlength=${ifDefined(o.maxlength)}
      ?autofocus=${o.autofocus ?? false}
      ?disabled=${o.disabled ?? false}
      aria-invalid=${ifDefined(o.error ? 'true' : undefined)}
      aria-describedby=${ifDefined(o.error ? `${id}-error` : undefined)}
    />
    ${o.error ? html`<p data-kc-part="error" id=${`${id}-error`} role="alert">${o.error}</p>` : nothing}
  </div>`;
}

function form(type: string, onSubmit: () => void, body: unknown): TemplateResult {
  return html`<form
    data-kc-part="form"
    data-kc-challenge=${type}
    novalidate
    @submit=${(e: Event) => {
      e.preventDefault();
      onSubmit();
    }}
  >
    ${body}
  </form>`;
}

function submitButton(label: string, disabled: boolean): TemplateResult {
  return html`<button data-kc-part="submit" type="submit" ?disabled=${disabled}>${label}</button>`;
}

function secondary(label: string, onClick: () => void, disabled: boolean): TemplateResult {
  return html`<button data-kc-part="secondary" type="button" ?disabled=${disabled} @click=${onClick}>${label}</button>`;
}

function description(text: string): TemplateResult {
  return html`<p data-kc-part="description">${text}</p>`;
}

function errorLine(text: string | undefined): TemplateResult | typeof nothing {
  return text ? html`<p data-kc-part="error" role="alert">${text}</p>` : nothing;
}

function skip<T extends ChallengeType>(ctx: ChallengeContext<T>, label: string): TemplateResult | typeof nothing {
  return ctx.challenge.skippable ? secondary(label, () => void ctx.submit({ kind: 'skip' }), ctx.isSubmitting) : nothing;
}

const code = (digits: number) => ({ inputmode: 'numeric', maxlength: digits, autocomplete: 'one-time-code' });

// ---------------------------------------------------------------------------------------------
// The default templates

function username(ctx: ChallengeContext<'username'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  const value = ctx.value('username', challenge.params.hint ?? '');
  const passkey = ctx.challenges.find((c): c is ChallengeOf<'passkey'> => c.type === 'passkey' && c.params !== undefined);
  return form('username', () => void ctx.submit({ kind: 'username', username: ctx.value('username', challenge.params.hint ?? '').trim() }), [
    field(ctx, {
      label: challenge.label ?? (challenge.params.allowEmail ? strings.usernameOrEmail : strings.username),
      name: 'username',
      value,
      // `webauthn` lets the browser list passkeys in this field's autofill (conditional mediation).
      autocomplete: passkey?.params?.discoverable ? 'username webauthn' : 'username',
      autofocus: true,
      disabled: isSubmitting,
      error: challengeError(strings, challenge),
    }),
    submitButton(strings.continue, isSubmitting || value.trim().length === 0),
    passkey ? secondary(strings.continueWithPasskey, () => void ctx.controller.usePasskey(passkey), isSubmitting) : nothing,
  ]);
}

function password(ctx: ChallengeContext<'password'>): TemplateResult {
  const { challenge, context, strings, isSubmitting } = ctx;
  const value = ctx.value('password');
  return form('password', () => void ctx.submit({ kind: 'password', password: ctx.value('password') }), [
    // A username field password managers can pair the password with.
    context.username
      ? html`<input data-kc-part="hidden-username" type="text" name="username" autocomplete="username" .value=${context.username} readonly hidden />`
      : nothing,
    field(ctx, {
      label: challenge.label ?? strings.password,
      name: 'password',
      type: 'password',
      autocomplete: 'current-password',
      autofocus: true,
      disabled: isSubmitting,
      error: challengeError(strings, challenge),
    }),
    submitButton(strings.signIn, isSubmitting || value.length === 0),
  ]);
}

function totp(ctx: ChallengeContext<'totp'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  const value = ctx.value('totp');
  // Only with a choice to make: one authenticator needs no credential_id (as in the native SDKs).
  const choice = challenge.params.credentials.length > 1;
  const credentialId = choice ? ctx.value('credential', challenge.params.credentials[0]?.id ?? '') : '';
  return form('totp', () => {
    const id = choice ? ctx.value('credential', credentialId) : '';
    void ctx.submit({ kind: 'totp', code: ctx.value('totp'), ...(id ? { credentialId: id } : {}) });
  }, [
    description(strings.enterTotp(challenge.params.digits)),
    choice
      ? html`<select
          data-kc-part="select"
          .value=${live(credentialId)}
          ?disabled=${isSubmitting}
          @change=${(e: Event) => ctx.setValue('credential', (e.target as HTMLSelectElement).value)}
        >
          ${challenge.params.credentials.map((c) => html`<option value=${c.id} ?selected=${c.id === credentialId}>${c.label}</option>`)}
        </select>`
      : nothing,
    field(ctx, {
      label: challenge.label ?? strings.authenticatorCode,
      name: 'totp',
      ...code(challenge.params.digits),
      autofocus: true,
      disabled: isSubmitting,
      error: challengeError(strings, challenge),
    }),
    submitButton(strings.verify, isSubmitting || value.length === 0),
  ]);
}

function otp(ctx: ChallengeContext<'otp'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  const p = challenge.params;
  const value = ctx.value('otp');
  const wait = ctx.countdown(p.resendAllowedAt);
  const destination = p.destinationMasked ?? (p.channel === 'sms' ? strings.yourPhone : strings.yourEmail);
  const resend = () => void ctx.submit({ kind: 'otpResend' });
  return form('otp', () => (p.sent ? void ctx.submit({ kind: 'otp', code: ctx.value('otp') }) : resend()), [
    description(p.sent ? strings.weSentCode(p.digits, destination) : strings.weCanSendCode(p.digits, destination)),
    p.sent
      ? field(ctx, {
          label: challenge.label ?? (p.channel === 'sms' ? strings.textMessageCode : strings.emailCode),
          name: 'otp',
          ...code(p.digits),
          autofocus: true,
          disabled: isSubmitting,
          error: challengeError(strings, challenge),
        })
      : nothing,
    p.sent
      ? [
          submitButton(strings.verify, isSubmitting || value.length === 0),
          secondary(wait > 0 ? strings.resendCodeIn(wait) : strings.resendCode, resend, isSubmitting || wait > 0),
        ]
      : submitButton(strings.sendCode, isSubmitting || wait > 0),
  ]);
}

function passkey(ctx: ChallengeContext<'passkey'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  return html`<div data-kc-part="form" data-kc-challenge="passkey">
    ${description(challenge.label ?? strings.passkeyTitle)} ${errorLine(challenge.error ? challengeError(strings, challenge) : undefined)}
    <button
      data-kc-part="submit"
      type="button"
      ?disabled=${isSubmitting || challenge.params === undefined}
      @click=${() => void ctx.controller.usePasskey(challenge)}
    >
      ${strings.continueWithPasskey}
    </button>
  </div>`;
}

function passkeyRegistration(ctx: ChallengeContext<'passkey_registration'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  return form('passkey_registration', () => void ctx.controller.registerPasskey(challenge, ctx.value('label').trim() || undefined), [
    description(challenge.label ?? strings.createAPasskey),
    field(ctx, { label: strings.passkeyName, name: 'label', disabled: isSubmitting, error: challengeError(strings, challenge) }),
    submitButton(strings.createPasskey, isSubmitting || challenge.params === undefined),
    skip(ctx, strings.notNow),
  ]);
}

function push(ctx: ChallengeContext<'push'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  const p = challenge.params;
  const device = p.devices[0] ?? 'your phone';
  const wait = ctx.countdown(p.resendAllowedAt);
  return html`<div data-kc-part="form" data-kc-challenge="push" data-kc-status=${p.status ?? (p.sent ? 'pending' : 'idle')}>
    ${description(p.sent ? strings.pushSent(device) : strings.pushCanSend(device))}
    ${p.isPending && p.userVerificationNumber
      ? html`<p data-kc-part="number" aria-live="polite">${strings.pushChooseNumber(p.userVerificationNumber)}</p>`
      : nothing}
    ${p.isPending ? html`<p data-kc-part="status" aria-live="polite">${strings.pushWaiting}</p>` : nothing}
    ${errorLine(challenge.error ? challengeError(strings, challenge) : undefined)}
    <button
      data-kc-part=${p.isPending ? 'secondary' : 'submit'}
      type="button"
      ?disabled=${isSubmitting || wait > 0}
      @click=${() => void ctx.submit({ kind: 'pushResend' })}
    >
      ${wait > 0 ? strings.resendCodeIn(wait) : strings.sendRequest}
    </button>
  </div>`;
}

function recoveryCode(ctx: ChallengeContext<'recovery_code'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  const value = ctx.value('recovery_code');
  const remaining = challenge.params.remaining;
  return form('recovery_code', () => void ctx.submit({ kind: 'recoveryCode', code: ctx.value('recovery_code').trim() }), [
    remaining !== undefined ? description(strings.recoveryCodeLeft(remaining)) : nothing,
    field(ctx, {
      label: challenge.label ?? strings.recoveryCode,
      name: 'recovery_code',
      autocomplete: 'one-time-code',
      autofocus: true,
      disabled: isSubmitting,
      error: challengeError(strings, challenge),
    }),
    submitButton(strings.verify, isSubmitting || value.trim().length === 0),
  ]);
}

function updatePassword(ctx: ChallengeContext<'update_password'>): TemplateResult {
  const { challenge, context, strings, isSubmitting } = ctx;
  const password = ctx.value('password');
  const confirm = ctx.value('password_confirm');
  const offerLogout = challenge.params.logoutOtherSessions !== undefined;
  const logoutOthers = ctx.value('logout', String(challenge.params.logoutOtherSessions ?? false)) === 'true';
  const mismatch = confirm.length > 0 && confirm !== password;
  return form(
    'update_password',
    () =>
      void ctx.submit({
        kind: 'updatePassword',
        password: ctx.value('password'),
        confirm: ctx.value('password_confirm'),
        ...(offerLogout ? { logoutOtherSessions: ctx.value('logout', String(challenge.params.logoutOtherSessions ?? false)) === 'true' } : {}),
      }),
    [
      description(challenge.label ?? strings.chooseNewPassword),
      html`<input type="text" name="username" autocomplete="username" .value=${challenge.params.username ?? context.username ?? ''} readonly hidden />`,
      challenge.params.hints.length > 0 ? html`<ul data-kc-part="hints">${challenge.params.hints.map((h) => html`<li>${h}</li>`)}</ul>` : nothing,
      field(ctx, {
        label: strings.newPassword,
        name: 'password',
        type: 'password',
        autocomplete: 'new-password',
        autofocus: true,
        disabled: isSubmitting,
        error: challengeError(strings, challenge),
      }),
      field(ctx, {
        label: strings.confirmNewPassword,
        name: 'password_confirm',
        type: 'password',
        autocomplete: 'new-password',
        disabled: isSubmitting,
        error: mismatch ? strings.passwordsDoNotMatch : undefined,
      }),
      offerLogout
        ? html`<label data-kc-part="checkbox">
            <input
              type="checkbox"
              .checked=${live(logoutOthers)}
              ?disabled=${isSubmitting}
              @change=${(e: Event) => ctx.setValue('logout', String((e.target as HTMLInputElement).checked))}
            />
            ${strings.logoutOtherSessions}
          </label>`
        : nothing,
      submitButton(strings.updatePassword, isSubmitting || password.length === 0 || mismatch || confirm.length === 0),
      skip(ctx, strings.cancel),
    ]
  );
}

function verifyEmail(ctx: ChallengeContext<'verify_email'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  const p = challenge.params;
  const value = ctx.value('code');
  const wait = ctx.countdown(p.resendAllowedAt);
  const resend = () => void ctx.submit({ kind: 'verifyEmailResend' });
  return form('verify_email', () => (p.sent ? void ctx.submit({ kind: 'verifyEmail', code: ctx.value('code') }) : resend()), [
    description(p.sent ? strings.weSentEmailCode(p.digits, p.emailMasked ?? '') : strings.verifyEmail),
    p.sent
      ? field(ctx, { label: strings.code, name: 'code', ...code(p.digits), autofocus: true, disabled: isSubmitting, error: challengeError(strings, challenge) })
      : nothing,
    p.sent ? submitButton(strings.verify, isSubmitting || value.length === 0) : submitButton(strings.sendCode, isSubmitting || wait > 0),
    p.sent ? secondary(wait > 0 ? strings.resendCodeIn(wait) : strings.resendCode, resend, isSubmitting || wait > 0) : nothing,
    skip(ctx, strings.notNow),
  ]);
}

function terms(ctx: ChallengeContext<'terms'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  const p = challenge.params;
  return html`<div data-kc-part="form" data-kc-challenge="terms">
    ${description(challenge.label ?? strings.terms)} ${p.text ? html`<div data-kc-part="terms-text">${p.text}</div>` : nothing}
    ${p.url ? html`<a data-kc-part="link" href=${p.url} target="_blank" rel="noreferrer">${strings.readFullTerms}</a>` : nothing}
    <button data-kc-part="submit" type="button" ?disabled=${isSubmitting} @click=${() => void ctx.submit({ kind: 'terms', accepted: true })}>
      ${strings.accept}
    </button>
    <button data-kc-part="secondary" type="button" ?disabled=${isSubmitting} @click=${() => void ctx.submit({ kind: 'terms', accepted: false })}>
      ${strings.decline}
    </button>
  </div>`;
}

function pin(ctx: ChallengeContext<'pin'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  const value = ctx.value('pin');
  const locked = isChallengeLocked(challenge);
  return form('pin', () => void ctx.submit({ kind: 'pin', pin: ctx.value('pin') }), [
    description(strings.pinSubtitle(challenge.params.length)),
    field(ctx, {
      label: challenge.label ?? strings.pinTitle,
      name: 'pin',
      type: 'password',
      inputmode: 'numeric',
      maxlength: challenge.params.length,
      autocomplete: 'off',
      autofocus: true,
      disabled: isSubmitting || locked,
      error: challengeError(strings, challenge),
    }),
    submitButton(strings.continue, isSubmitting || locked || value.length !== challenge.params.length),
  ]);
}

function pinSetup(ctx: ChallengeContext<'pin_setup'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  const value = ctx.value('pin');
  const confirm = ctx.value('pin_confirm');
  const length = challenge.params.length;
  const pinField = { type: 'password', inputmode: 'numeric', maxlength: length, autocomplete: 'off', disabled: isSubmitting };
  return form('pin_setup', () => void ctx.submit({ kind: 'pinSetup', pin: ctx.value('pin'), confirm: ctx.value('pin_confirm') }), [
    description(strings.pinChooseSubtitle(length)),
    field(ctx, { label: strings.pinChooseTitle, name: 'pin', ...pinField, autofocus: true, error: challengeError(strings, challenge) }),
    field(ctx, { label: strings.pinConfirm, name: 'pin_confirm', ...pinField }),
    submitButton(strings.continue, isSubmitting || value.length !== length || confirm.length !== length),
    skip(ctx, strings.notNow),
  ]);
}

/** Choose the active organization (spec/03 §4.20): one radio per organization, the active one preselected. */
function organizationSelect(ctx: ChallengeContext<'organization_select'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  const p = challenge.params;
  const selected = ctx.value('organization_id', p.activeId ?? p.organizations[0]?.id ?? '');
  const name = ctx.id('organization');
  return form('organization_select', () => void ctx.submit({ kind: 'organizationSelect', organizationId: ctx.value('organization_id', p.activeId ?? p.organizations[0]?.id ?? '') }), [
    description(strings.chooseOrganizationSubtitle),
    html`<fieldset data-kc-part="options" ?disabled=${isSubmitting}>
      <legend data-kc-part="label">${challenge.label ?? strings.chooseOrganization}</legend>
      ${p.organizations.map(
        (o) => html`<label data-kc-part="option" data-kc-organization=${o.id}>
          <input type="radio" name=${name} .value=${o.id} .checked=${selected === o.id} @change=${() => ctx.setValue('organization_id', o.id)} />
          ${o.displayName ?? o.name}
        </label>`
      )}
    </fieldset>`,
    errorLine(challengeError(strings, challenge)),
    submitButton(strings.continue, isSubmitting || selected === ''),
  ]);
}

/**
 * Approve the sign-in from an emailed link (spec/03 §4.21): send the link, then wait while the
 * controller polls; opening the link on any device continues the sign-in here.
 */
function magicLink(ctx: ChallengeContext<'magic_link'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  const p = challenge.params;
  const wait = ctx.countdown(p.resendAllowedAt);
  const destination = p.emailMasked ?? strings.yourEmail;
  return html`<div data-kc-part="form" data-kc-challenge="magic_link" data-kc-status=${p.isPending ? 'pending' : 'idle'}>
    ${description(p.sent ? strings.magicLinkSent(destination) : strings.magicLinkCanSend(destination))}
    ${p.isPending ? html`<p data-kc-part="status" aria-live="polite">${strings.magicLinkWaiting}</p>` : nothing}
    ${errorLine(challenge.error ? challengeError(strings, challenge) : undefined)}
    <button
      data-kc-part=${p.isPending ? 'secondary' : 'submit'}
      type="button"
      ?disabled=${isSubmitting || wait > 0}
      @click=${() => void ctx.submit({ kind: 'magicLinkSend' })}
    >
      ${wait > 0 ? strings.sendAnotherLinkIn(wait) : p.isPending ? strings.sendAnotherLink : strings.sendLink}
    </button>
  </div>`;
}

/**
 * The captcha (spec/03 §4.22): the controller solves the ALTCHA puzzle by itself and continues, so
 * this only says what is happening; "Try again" solves it once more after `captcha_failed`.
 */
function captcha(ctx: ChallengeContext<'captcha'>): TemplateResult {
  const { challenge, strings, isSubmitting, verifying } = ctx;
  if (!challenge.supported) return unsupported(ctx as unknown as ChallengeContext);
  const busy = verifying === true || isSubmitting;
  return html`<div data-kc-part="form" data-kc-challenge="captcha" data-kc-status=${busy ? 'verifying' : 'idle'}>
    ${busy
      ? html`<p data-kc-part="status" role="status" aria-live="polite">${strings.captchaVerifying}</p>`
      : html`<button data-kc-part="submit" type="button" @click=${() => void ctx.controller.solveCaptcha(challenge)}>
          ${strings.retry}
        </button>`}
  </div>`;
}

/** New-user registration (spec/22 phase 3): the realm's user-profile fields, then the password. */
function registration(ctx: ChallengeContext<'registration'>): TemplateResult {
  const { challenge, strings, isSubmitting } = ctx;
  const p = challenge.params;
  const attr = (name: string) => ctx.value(`attr:${name}`, p.attributes.find((a) => a.name === name)?.defaultValue ?? '');
  const password = ctx.value('password');
  const confirm = ctx.value('password_confirm');
  const fieldError = (name: string) => p.fieldErrors[name]?.join(' ');
  const missing = p.attributes.some((a) => a.required && attr(a.name).trim().length === 0);
  const submit = () =>
    void ctx.submit({
      kind: 'registration',
      attributes: Object.fromEntries(p.attributes.map((a) => [a.name, attr(a.name).trim()])),
      password: ctx.value('password'),
      confirm: ctx.value('password_confirm'),
    });
  return form('registration', submit, [
    challenge.error && challenge.error.code !== 'invalid_profile'
      ? errorLine(errorMessage(strings, challenge.error.code, challenge.error.message))
      : nothing,
    p.attributes.map((a, index) => {
      const error = fieldError(a.name);
      if (a.inputType === 'select' && a.options.length > 0) {
        return html`<div data-kc-part="field" data-kc-field=${a.name} data-invalid=${ifDefined(error ? '' : undefined)}>
          <label data-kc-part="label">
            ${a.displayName}
            <select
              data-kc-part="select"
              name=${a.name}
              .value=${live(attr(a.name))}
              ?disabled=${isSubmitting}
              ?required=${a.required}
              @change=${(e: Event) => ctx.setValue(`attr:${a.name}`, (e.target as HTMLSelectElement).value)}
            >
              <option value=""></option>
              ${a.options.map((o) => html`<option value=${o} ?selected=${o === attr(a.name)}>${o}</option>`)}
            </select>
          </label>
          ${errorLine(error)}
        </div>`;
      }
      return field(ctx, {
        label: a.displayName,
        name: a.name,
        type: attributeInputType(a.inputType, a.name),
        value: attr(a.name),
        onInput: (v) => ctx.setValue(`attr:${a.name}`, v),
        autocomplete: attributeAutocomplete(a.name) ?? 'off',
        autofocus: index === 0,
        disabled: isSubmitting,
        error,
      });
    }),
    p.passwordHints.length > 0 ? html`<ul data-kc-part="hints">${p.passwordHints.map((h) => html`<li>${h}</li>`)}</ul>` : nothing,
    field(ctx, {
      label: strings.password,
      name: 'password',
      type: 'password',
      autocomplete: 'new-password',
      disabled: isSubmitting,
      error: fieldError('password'),
    }),
    field(ctx, {
      label: strings.confirmPassword,
      name: 'password_confirm',
      type: 'password',
      autocomplete: 'new-password',
      disabled: isSubmitting,
      error: confirm.length > 0 && confirm !== password ? strings.passwordsDoNotMatch : fieldError('password_confirm'),
    }),
    submitButton(strings.createAccount, isSubmitting || missing || password.length === 0 || confirm !== password),
  ]);
}

/** Challenge types the web cannot answer in place (push enrollment is for phones, `select`, unknown). */
function unsupported<T extends ChallengeType>(ctx: ChallengeContext<T>): TemplateResult {
  return html`<div data-kc-part="form" data-kc-challenge=${ctx.challenge.wireType}>
    ${description(ctx.strings.unsupported(ctx.challenge.wireType))} ${skip(ctx, ctx.strings.notNow)}
  </div>`;
}

export const defaultChallengeRenderers: ChallengeRenderers = {
  username,
  password,
  totp,
  otp,
  passkey,
  passkey_registration: passkeyRegistration,
  push,
  push_enrollment: unsupported,
  recovery_code: recoveryCode,
  update_password: updatePassword,
  verify_email: verifyEmail,
  terms,
  pin,
  pin_setup: pinSetup,
  registration,
  organization_select: organizationSelect,
  magic_link: magicLink,
  captcha,
  select: unsupported,
  unknown: unsupported,
};
