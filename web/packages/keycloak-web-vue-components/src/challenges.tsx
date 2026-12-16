/** @jsxImportSource vue */
import { defineComponent, onScopeDispose, ref, watch, type Component, type PropType, type VNode, type VNodeChild } from 'vue';
import {
  attributeAutocomplete,
  attributeInputType,
  challengeError,
  errorMessage,
  isChallengeLocked,
  millisUntil,
  type Challenge,
  type ChallengeAnswer,
  type ChallengeOf,
  type ChallengeType,
  type FlowContext,
  type LoginController,
  type LoginStrings,
} from '@p2-inc/keycloak-web';

/** What every challenge component (and every `#challenge-<type>` slot) gets. */
export interface ChallengeProps<T extends ChallengeType = ChallengeType> {
  challenge: ChallengeOf<T>;
  /** The whole set, for components that combine entries (a username field with a passkey button). */
  challenges: Challenge[];
  context: FlowContext;
  controller: LoginController;
  strings: LoginStrings;
  isSubmitting: boolean;
  /** The controller is solving a `captcha` puzzle (`LoginState.verifying`, spec/03 §4.22). */
  verifying?: boolean;
  submit: (answer: ChallengeAnswer) => Promise<void>;
}

/**
 * One component per challenge type; `<SignIn :components="{ password: MyPassword }">` replaces one.
 * A component may declare only the props it uses. A map that leaves out a type does not compile.
 */
export type ChallengeComponents = { [T in ChallengeType]: Component<Partial<ChallengeProps<T>>> };

/** The `#challenge-<type>` scoped slots of the login views, typed per challenge type. */
export type ChallengeSlots = { [T in ChallengeType as `challenge-${T}`]?: (props: ChallengeProps<T>) => VNode[] };

/**
 * The runtime props declaration of a challenge component, for your own: `defineComponent((props:
 * ChallengeProps<'password'>) => () => …, { props: [...challengePropNames] })`. With `<script setup>`,
 * `defineProps<ChallengeProps<'password'>>()` declares them.
 */
export const challengePropNames = ['challenge', 'challenges', 'context', 'controller', 'strings', 'isSubmitting', 'verifying', 'submit'] as const;

function defineChallenge<T extends ChallengeType>(name: string, setup: (props: ChallengeProps<T>) => () => VNodeChild) {
  return defineComponent((props: ChallengeProps<T>) => setup(props), { name, props: [...challengePropNames] });
}

// ---------------------------------------------------------------------------------------------
// Small unstyled building blocks. Every element carries `data-kc-part` so a stylesheet (or the
// web components' theme.css) can target it without class names. The markup is the React
// components' markup, element for element.

let nextId = 0;

/** An id prefix for one component instance's label/input pairs (`useId()` needs Vue 3.5). */
export function useFieldId(): string {
  nextId += 1;
  return `kcv${nextId}`;
}

export interface FieldOptions {
  /** From {@link useFieldId}; the input's id is `<id>-<name>`. */
  id: string;
  label: string;
  name: string;
  type?: string;
  value: string;
  onInput: (value: string) => void;
  autocomplete?: string;
  inputmode?: 'numeric' | 'text' | 'email';
  maxlength?: number;
  autofocus?: boolean;
  disabled?: boolean;
  error?: string;
}

/** A labelled input with its error, as a render function (the `<Field>` component's markup). */
export function renderField(o: FieldOptions): VNode {
  const id = `${o.id}-${o.name}`;
  return (
    <div data-kc-part="field" data-kc-field={o.name} data-invalid={o.error ? '' : undefined}>
      <label data-kc-part="label" for={id}>
        {o.label}
      </label>
      <input
        data-kc-part="input"
        id={id}
        name={o.name}
        type={o.type ?? 'text'}
        value={o.value}
        onInput={(e: Event) => o.onInput((e.target as HTMLInputElement).value)}
        autocomplete={o.autocomplete}
        inputmode={o.inputmode}
        maxlength={o.maxlength}
        autofocus={o.autofocus}
        disabled={o.disabled}
        aria-invalid={o.error ? true : undefined}
        aria-describedby={o.error ? `${id}-error` : undefined}
      />
      {o.error ? (
        <p data-kc-part="error" id={`${id}-error`} role="alert">
          {o.error}
        </p>
      ) : null}
    </div>
  );
}

/** A labelled input with its error, for custom challenge components: `<Field v-model="code" label="Code" name="code" />`. */
export const Field = defineComponent({
  name: 'KcField',
  props: {
    label: { type: String, required: true },
    name: { type: String, required: true },
    type: String,
    modelValue: { type: String, default: '' },
    autocomplete: String,
    inputmode: String as PropType<'numeric' | 'text' | 'email'>,
    maxlength: Number,
    autofocus: Boolean,
    disabled: Boolean,
    error: String,
  },
  emits: { 'update:modelValue': (_value: string) => true },
  setup(props, { emit }) {
    const id = useFieldId();
    return () =>
      renderField({
        id,
        label: props.label,
        name: props.name,
        value: props.modelValue,
        onInput: (v) => emit('update:modelValue', v),
        ...(props.type !== undefined && { type: props.type }),
        ...(props.autocomplete !== undefined && { autocomplete: props.autocomplete }),
        ...(props.inputmode !== undefined && { inputmode: props.inputmode }),
        ...(props.maxlength !== undefined && { maxlength: props.maxlength }),
        autofocus: props.autofocus,
        disabled: props.disabled,
        ...(props.error !== undefined && { error: props.error }),
      });
  },
});

function renderForm(type: string, onSubmit: () => void, children: VNodeChild[]): VNode {
  return (
    <form
      data-kc-part="form"
      data-kc-challenge={type}
      novalidate
      onSubmit={(e: Event) => {
        e.preventDefault();
        onSubmit();
      }}
    >
      {children}
    </form>
  );
}

function renderSubmit(label: string, disabled?: boolean): VNode {
  return (
    <button data-kc-part="submit" type="submit" disabled={disabled}>
      {label}
    </button>
  );
}

function renderSecondary(label: string, onClick: () => void, disabled?: boolean): VNode {
  return (
    <button data-kc-part="secondary" type="button" onClick={onClick} disabled={disabled}>
      {label}
    </button>
  );
}

function renderDescription(text: VNodeChild): VNode {
  return <p data-kc-part="description">{text}</p>;
}

function renderChallengeError(strings: LoginStrings, challenge: Challenge): VNode | null {
  return challenge.error ? (
    <p data-kc-part="error" role="alert">
      {challengeError(strings, challenge)}
    </p>
  ) : null;
}

/** Seconds until `instant()` (epoch ms), ticking once a second; read it in the render function. */
function useCountdown(instant: () => number | undefined): () => number {
  // Read the clock on every render: a new instant counts from now, not from when the screen mounted.
  const tick = ref(0);
  let timer: ReturnType<typeof setInterval> | undefined;
  const stop = () => {
    if (timer !== undefined) clearInterval(timer);
    timer = undefined;
  };
  watch(
    instant,
    (at) => {
      stop();
      if (millisUntil(at) <= 0) return;
      timer = setInterval(() => {
        tick.value += 1;
        if (millisUntil(at) <= 0) stop();
      }, 1000);
    },
    { immediate: true }
  );
  onScopeDispose(stop);
  return () => {
    void tick.value;
    return Math.ceil(millisUntil(instant()) / 1000);
  };
}

function codeLength(digits: number): { inputmode: 'numeric'; maxlength: number; autocomplete: string } {
  return { inputmode: 'numeric', maxlength: digits, autocomplete: 'one-time-code' };
}

// ---------------------------------------------------------------------------------------------
// The default components

export const UsernameChallenge = defineChallenge<'username'>('UsernameChallenge', (props) => {
  const id = useFieldId();
  const username = ref(props.challenge.params.hint ?? '');
  return () => {
    const { challenge, challenges, controller, strings, isSubmitting, submit } = props;
    const passkey = challenges.find((c): c is ChallengeOf<'passkey'> => c.type === 'passkey' && c.params !== undefined);
    return renderForm('username', () => void submit({ kind: 'username', username: username.value.trim() }), [
      renderField({
        id,
        label: challenge.label ?? (challenge.params.allowEmail ? strings.usernameOrEmail : strings.username),
        name: 'username',
        value: username.value,
        onInput: (v) => (username.value = v),
        // `webauthn` lets the browser list passkeys in this field's autofill (conditional mediation).
        autocomplete: passkey?.params?.discoverable ? 'username webauthn' : 'username',
        autofocus: true,
        disabled: isSubmitting,
        error: challengeError(strings, challenge),
      }),
      renderSubmit(strings.continue, isSubmitting || username.value.trim().length === 0),
      passkey ? renderSecondary(strings.continueWithPasskey, () => void controller.usePasskey(passkey), isSubmitting) : null,
    ]);
  };
});

export const PasswordChallenge = defineChallenge<'password'>('PasswordChallenge', (props) => {
  const id = useFieldId();
  const password = ref('');
  return () => {
    const { challenge, context, strings, isSubmitting, submit } = props;
    return renderForm('password', () => void submit({ kind: 'password', password: password.value }), [
      // A username field password managers can pair the password with.
      context.username ? (
        <input data-kc-part="hidden-username" type="text" name="username" autocomplete="username" value={context.username} readonly hidden />
      ) : null,
      renderField({
        id,
        label: challenge.label ?? strings.password,
        name: 'password',
        type: 'password',
        value: password.value,
        onInput: (v) => (password.value = v),
        autocomplete: 'current-password',
        autofocus: true,
        disabled: isSubmitting,
        error: challengeError(strings, challenge),
      }),
      renderSubmit(strings.signIn, isSubmitting || password.value.length === 0),
    ]);
  };
});

export const TotpChallenge = defineChallenge<'totp'>('TotpChallenge', (props) => {
  const id = useFieldId();
  const code = ref('');
  // Only with a choice to make: one authenticator needs no credential_id (as in the native SDKs).
  const credentialId = ref(props.challenge.params.credentials.length > 1 ? props.challenge.params.credentials[0]?.id : undefined);
  return () => {
    const { challenge, strings, isSubmitting, submit } = props;
    const choice = challenge.params.credentials.length > 1;
    return renderForm(
      'totp',
      () => void submit({ kind: 'totp', code: code.value, ...(credentialId.value ? { credentialId: credentialId.value } : {}) }),
      [
        renderDescription(strings.enterTotp(challenge.params.digits)),
        choice ? (
          <select
            data-kc-part="select"
            value={credentialId.value}
            onChange={(e: Event) => (credentialId.value = (e.target as HTMLSelectElement).value)}
            disabled={isSubmitting}
          >
            {challenge.params.credentials.map((c) => (
              <option key={c.id} value={c.id}>
                {c.label}
              </option>
            ))}
          </select>
        ) : null,
        renderField({
          id,
          label: challenge.label ?? strings.authenticatorCode,
          name: 'totp',
          value: code.value,
          onInput: (v) => (code.value = v),
          ...codeLength(challenge.params.digits),
          autofocus: true,
          disabled: isSubmitting,
          error: challengeError(strings, challenge),
        }),
        renderSubmit(strings.verify, isSubmitting || code.value.length === 0),
      ]
    );
  };
});

export const OtpChallenge = defineChallenge<'otp'>('OtpChallenge', (props) => {
  const id = useFieldId();
  const code = ref('');
  const wait = useCountdown(() => props.challenge.params.resendAllowedAt);
  return () => {
    const { challenge, strings, isSubmitting, submit } = props;
    const p = challenge.params;
    const seconds = wait();
    const destination = p.destinationMasked ?? (p.channel === 'sms' ? strings.yourPhone : strings.yourEmail);
    return renderForm('otp', () => void (p.sent ? submit({ kind: 'otp', code: code.value }) : submit({ kind: 'otpResend' })), [
      renderDescription(p.sent ? strings.weSentCode(p.digits, destination) : strings.weCanSendCode(p.digits, destination)),
      p.sent
        ? renderField({
            id,
            label: challenge.label ?? (p.channel === 'sms' ? strings.textMessageCode : strings.emailCode),
            name: 'otp',
            value: code.value,
            onInput: (v) => (code.value = v),
            ...codeLength(p.digits),
            autofocus: true,
            disabled: isSubmitting,
            error: challengeError(strings, challenge),
          })
        : null,
      ...(p.sent
        ? [
            renderSubmit(strings.verify, isSubmitting || code.value.length === 0),
            renderSecondary(
              seconds > 0 ? strings.resendCodeIn(seconds) : strings.resendCode,
              () => void submit({ kind: 'otpResend' }),
              isSubmitting || seconds > 0
            ),
          ]
        : [renderSubmit(strings.sendCode, isSubmitting || seconds > 0)]),
    ]);
  };
});

export const PasskeyChallenge = defineChallenge<'passkey'>('PasskeyChallenge', (props) => () => {
  const { challenge, controller, strings, isSubmitting } = props;
  return (
    <div data-kc-part="form" data-kc-challenge="passkey">
      {renderDescription(challenge.label ?? strings.passkeyTitle)}
      {renderChallengeError(strings, challenge)}
      <button
        data-kc-part="submit"
        type="button"
        disabled={isSubmitting || challenge.params === undefined}
        onClick={() => void controller.usePasskey(challenge)}
      >
        {strings.continueWithPasskey}
      </button>
    </div>
  );
});

export const PasskeyRegistrationChallenge = defineChallenge<'passkey_registration'>('PasskeyRegistrationChallenge', (props) => {
  const id = useFieldId();
  const label = ref('');
  return () => {
    const { challenge, controller, strings, isSubmitting, submit } = props;
    return renderForm('passkey_registration', () => void controller.registerPasskey(challenge, label.value.trim() || undefined), [
      renderDescription(challenge.label ?? strings.createAPasskey),
      renderField({
        id,
        label: strings.passkeyName,
        name: 'label',
        value: label.value,
        onInput: (v) => (label.value = v),
        disabled: isSubmitting,
        error: challengeError(strings, challenge),
      }),
      renderSubmit(strings.createPasskey, isSubmitting || challenge.params === undefined),
      challenge.skippable ? renderSecondary(strings.notNow, () => void submit({ kind: 'skip' }), isSubmitting) : null,
    ]);
  };
});

export const PushChallenge = defineChallenge<'push'>('PushChallenge', (props) => {
  const wait = useCountdown(() => props.challenge.params.resendAllowedAt);
  return () => {
    const { challenge, strings, isSubmitting, submit } = props;
    const p = challenge.params;
    const device = p.devices[0] ?? 'your phone';
    const seconds = wait();
    return (
      <div data-kc-part="form" data-kc-challenge="push" data-kc-status={p.status ?? (p.sent ? 'pending' : 'idle')}>
        {renderDescription(p.sent ? strings.pushSent(device) : strings.pushCanSend(device))}
        {p.isPending && p.userVerificationNumber ? (
          <p data-kc-part="number" aria-live="polite">
            {strings.pushChooseNumber(p.userVerificationNumber)}
          </p>
        ) : null}
        {p.isPending ? (
          <p data-kc-part="status" aria-live="polite">
            {strings.pushWaiting}
          </p>
        ) : null}
        {renderChallengeError(strings, challenge)}
        <button
          data-kc-part={p.isPending ? 'secondary' : 'submit'}
          type="button"
          disabled={isSubmitting || seconds > 0}
          onClick={() => void submit({ kind: 'pushResend' })}
        >
          {seconds > 0 ? strings.resendCodeIn(seconds) : strings.sendRequest}
        </button>
      </div>
    );
  };
});

export const RecoveryCodeChallenge = defineChallenge<'recovery_code'>('RecoveryCodeChallenge', (props) => {
  const id = useFieldId();
  const code = ref('');
  return () => {
    const { challenge, strings, isSubmitting, submit } = props;
    const remaining = challenge.params.remaining;
    return renderForm('recovery_code', () => void submit({ kind: 'recoveryCode', code: code.value.trim() }), [
      remaining !== undefined ? renderDescription(strings.recoveryCodeLeft(remaining)) : null,
      renderField({
        id,
        label: challenge.label ?? strings.recoveryCode,
        name: 'recovery_code',
        value: code.value,
        onInput: (v) => (code.value = v),
        autocomplete: 'one-time-code',
        autofocus: true,
        disabled: isSubmitting,
        error: challengeError(strings, challenge),
      }),
      renderSubmit(strings.verify, isSubmitting || code.value.trim().length === 0),
    ]);
  };
});

export const UpdatePasswordChallenge = defineChallenge<'update_password'>('UpdatePasswordChallenge', (props) => {
  const id = useFieldId();
  const password = ref('');
  const confirm = ref('');
  const logoutOthers = ref(props.challenge.params.logoutOtherSessions ?? false);
  return () => {
    const { challenge, context, strings, isSubmitting, submit } = props;
    const offerLogout = challenge.params.logoutOtherSessions !== undefined;
    const mismatch = confirm.value.length > 0 && confirm.value !== password.value;
    return renderForm(
      'update_password',
      () =>
        void submit({
          kind: 'updatePassword',
          password: password.value,
          confirm: confirm.value,
          ...(offerLogout ? { logoutOtherSessions: logoutOthers.value } : {}),
        }),
      [
        renderDescription(challenge.label ?? strings.chooseNewPassword),
        <input type="text" name="username" autocomplete="username" value={challenge.params.username ?? context.username ?? ''} readonly hidden />,
        challenge.params.hints.length > 0 ? (
          <ul data-kc-part="hints">
            {challenge.params.hints.map((h) => (
              <li key={h}>{h}</li>
            ))}
          </ul>
        ) : null,
        renderField({
          id,
          label: strings.newPassword,
          name: 'password',
          type: 'password',
          value: password.value,
          onInput: (v) => (password.value = v),
          autocomplete: 'new-password',
          autofocus: true,
          disabled: isSubmitting,
          error: challengeError(strings, challenge),
        }),
        renderField({
          id,
          label: strings.confirmNewPassword,
          name: 'password_confirm',
          type: 'password',
          value: confirm.value,
          onInput: (v) => (confirm.value = v),
          autocomplete: 'new-password',
          disabled: isSubmitting,
          ...(mismatch && { error: strings.passwordsDoNotMatch }),
        }),
        offerLogout ? (
          <label data-kc-part="checkbox">
            <input
              type="checkbox"
              checked={logoutOthers.value}
              onChange={(e: Event) => (logoutOthers.value = (e.target as HTMLInputElement).checked)}
              disabled={isSubmitting}
            />
            {strings.logoutOtherSessions}
          </label>
        ) : null,
        renderSubmit(strings.updatePassword, isSubmitting || password.value.length === 0 || mismatch || confirm.value.length === 0),
        challenge.skippable ? renderSecondary(strings.cancel, () => void submit({ kind: 'skip' }), isSubmitting) : null,
      ]
    );
  };
});

export const VerifyEmailChallenge = defineChallenge<'verify_email'>('VerifyEmailChallenge', (props) => {
  const id = useFieldId();
  const code = ref('');
  const wait = useCountdown(() => props.challenge.params.resendAllowedAt);
  return () => {
    const { challenge, strings, isSubmitting, submit } = props;
    const p = challenge.params;
    const seconds = wait();
    return renderForm('verify_email', () => void (p.sent ? submit({ kind: 'verifyEmail', code: code.value }) : submit({ kind: 'verifyEmailResend' })), [
      renderDescription(p.sent ? strings.weSentEmailCode(p.digits, p.emailMasked ?? '') : strings.verifyEmail),
      p.sent
        ? renderField({
            id,
            label: strings.code,
            name: 'code',
            value: code.value,
            onInput: (v) => (code.value = v),
            ...codeLength(p.digits),
            autofocus: true,
            disabled: isSubmitting,
            error: challengeError(strings, challenge),
          })
        : null,
      p.sent ? renderSubmit(strings.verify, isSubmitting || code.value.length === 0) : renderSubmit(strings.sendCode, isSubmitting || seconds > 0),
      p.sent
        ? renderSecondary(
            seconds > 0 ? strings.resendCodeIn(seconds) : strings.resendCode,
            () => void submit({ kind: 'verifyEmailResend' }),
            isSubmitting || seconds > 0
          )
        : null,
      challenge.skippable ? renderSecondary(strings.notNow, () => void submit({ kind: 'skip' }), isSubmitting) : null,
    ]);
  };
});

export const TermsChallenge = defineChallenge<'terms'>('TermsChallenge', (props) => () => {
  const { challenge, strings, isSubmitting, submit } = props;
  const p = challenge.params;
  return (
    <div data-kc-part="form" data-kc-challenge="terms">
      {renderDescription(challenge.label ?? strings.terms)}
      {p.text ? <div data-kc-part="terms-text">{p.text}</div> : null}
      {p.url ? (
        <a data-kc-part="link" href={p.url} target="_blank" rel="noreferrer">
          {strings.readFullTerms}
        </a>
      ) : null}
      <button data-kc-part="submit" type="button" disabled={isSubmitting} onClick={() => void submit({ kind: 'terms', accepted: true })}>
        {strings.accept}
      </button>
      <button data-kc-part="secondary" type="button" disabled={isSubmitting} onClick={() => void submit({ kind: 'terms', accepted: false })}>
        {strings.decline}
      </button>
    </div>
  );
});

export const PinChallenge = defineChallenge<'pin'>('PinChallenge', (props) => {
  const id = useFieldId();
  const pin = ref('');
  return () => {
    const { challenge, strings, isSubmitting, submit } = props;
    const locked = isChallengeLocked(challenge);
    return renderForm('pin', () => void submit({ kind: 'pin', pin: pin.value }), [
      renderDescription(strings.pinSubtitle(challenge.params.length)),
      renderField({
        id,
        label: challenge.label ?? strings.pinTitle,
        name: 'pin',
        type: 'password',
        value: pin.value,
        onInput: (v) => (pin.value = v),
        inputmode: 'numeric',
        maxlength: challenge.params.length,
        autocomplete: 'off',
        autofocus: true,
        disabled: isSubmitting || locked,
        error: challengeError(strings, challenge),
      }),
      renderSubmit(strings.continue, isSubmitting || locked || pin.value.length !== challenge.params.length),
    ]);
  };
});

export const PinSetupChallenge = defineChallenge<'pin_setup'>('PinSetupChallenge', (props) => {
  const id = useFieldId();
  const pin = ref('');
  const confirm = ref('');
  return () => {
    const { challenge, strings, isSubmitting, submit } = props;
    const length = challenge.params.length;
    return renderForm('pin_setup', () => void submit({ kind: 'pinSetup', pin: pin.value, confirm: confirm.value }), [
      renderDescription(strings.pinChooseSubtitle(length)),
      renderField({
        id,
        label: strings.pinChooseTitle,
        name: 'pin',
        type: 'password',
        value: pin.value,
        onInput: (v) => (pin.value = v),
        inputmode: 'numeric',
        maxlength: length,
        autocomplete: 'off',
        autofocus: true,
        disabled: isSubmitting,
        error: challengeError(strings, challenge),
      }),
      renderField({
        id,
        label: strings.pinConfirm,
        name: 'pin_confirm',
        type: 'password',
        value: confirm.value,
        onInput: (v) => (confirm.value = v),
        inputmode: 'numeric',
        maxlength: length,
        autocomplete: 'off',
        disabled: isSubmitting,
      }),
      renderSubmit(strings.continue, isSubmitting || pin.value.length !== length || confirm.value.length !== length),
      challenge.skippable ? renderSecondary(strings.notNow, () => void submit({ kind: 'skip' }), isSubmitting) : null,
    ]);
  };
});

/** New-user registration (spec/22 phase 3): the realm's user-profile fields, then the password. */
export const RegistrationChallenge = defineChallenge<'registration'>('RegistrationChallenge', (props) => {
  const id = useFieldId();
  const values = ref<Record<string, string>>(Object.fromEntries(props.challenge.params.attributes.map((a) => [a.name, a.defaultValue ?? ''])));
  const password = ref('');
  const confirm = ref('');
  return () => {
    const { challenge, strings, isSubmitting, submit } = props;
    const p = challenge.params;
    const set = (name: string) => (value: string) => {
      values.value = { ...values.value, [name]: value };
    };
    const fieldError = (name: string) => p.fieldErrors[name]?.join(' ');
    const missing = p.attributes.some((a) => a.required && (values.value[a.name] ?? '').trim().length === 0);
    return renderForm(
      'registration',
      () =>
        void submit({
          kind: 'registration',
          attributes: Object.fromEntries(Object.entries(values.value).map(([k, v]) => [k, v.trim()])),
          password: password.value,
          confirm: confirm.value,
        }),
      [
        challenge.error && challenge.error.code !== 'invalid_profile' ? (
          <p data-kc-part="error" role="alert">
            {errorMessage(strings, challenge.error.code, challenge.error.message)}
          </p>
        ) : null,
        ...p.attributes.map((a, index) =>
          a.inputType === 'select' && a.options.length > 0 ? (
            <div key={a.name} data-kc-part="field" data-kc-field={a.name} data-invalid={fieldError(a.name) ? '' : undefined}>
              <label data-kc-part="label">
                {a.displayName}
                <select
                  data-kc-part="select"
                  name={a.name}
                  value={values.value[a.name]}
                  onChange={(e: Event) => set(a.name)((e.target as HTMLSelectElement).value)}
                  disabled={isSubmitting}
                  required={a.required}
                >
                  <option value="" />
                  {a.options.map((o) => (
                    <option key={o} value={o}>
                      {o}
                    </option>
                  ))}
                </select>
              </label>
              {fieldError(a.name) ? (
                <p data-kc-part="error" role="alert">
                  {fieldError(a.name)}
                </p>
              ) : null}
            </div>
          ) : (
            renderField({
              id,
              label: a.displayName,
              name: a.name,
              type: attributeInputType(a.inputType, a.name),
              value: values.value[a.name] ?? '',
              onInput: set(a.name),
              autocomplete: attributeAutocomplete(a.name) ?? 'off',
              autofocus: index === 0,
              disabled: isSubmitting,
              ...(fieldError(a.name) !== undefined && { error: fieldError(a.name) }),
            })
          )
        ),
        p.passwordHints.length > 0 ? (
          <ul data-kc-part="hints">
            {p.passwordHints.map((h) => (
              <li key={h}>{h}</li>
            ))}
          </ul>
        ) : null,
        renderField({
          id,
          label: strings.password,
          name: 'password',
          type: 'password',
          value: password.value,
          onInput: (v) => (password.value = v),
          autocomplete: 'new-password',
          disabled: isSubmitting,
          ...(fieldError('password') !== undefined && { error: fieldError('password') }),
        }),
        renderField({
          id,
          label: strings.confirmPassword,
          name: 'password_confirm',
          type: 'password',
          value: confirm.value,
          onInput: (v) => (confirm.value = v),
          autocomplete: 'new-password',
          disabled: isSubmitting,
          error: confirm.value.length > 0 && confirm.value !== password.value ? strings.passwordsDoNotMatch : fieldError('password_confirm'),
        }),
        renderSubmit(strings.createAccount, isSubmitting || missing || password.value.length === 0 || confirm.value !== password.value),
      ]
    );
  };
});

/** Choose the active organization (spec/03 §4.20): one radio per organization, the active one preselected. */
export const OrganizationSelectChallenge = defineChallenge<'organization_select'>('OrganizationSelectChallenge', (props) => {
  const name = `${useFieldId()}-organization`;
  const selected = ref(props.challenge.params.activeId ?? props.challenge.params.organizations[0]?.id ?? '');
  return () => {
    const { challenge, strings, isSubmitting, submit } = props;
    const p = challenge.params;
    return renderForm('organization_select', () => void submit({ kind: 'organizationSelect', organizationId: selected.value }), [
      renderDescription(strings.chooseOrganizationSubtitle),
      <fieldset data-kc-part="options" disabled={isSubmitting}>
        <legend data-kc-part="label">{challenge.label ?? strings.chooseOrganization}</legend>
        {p.organizations.map((o) => (
          <label key={o.id} data-kc-part="option" data-kc-organization={o.id}>
            <input type="radio" name={name} value={o.id} checked={selected.value === o.id} onChange={() => (selected.value = o.id)} />
            {o.displayName ?? o.name}
          </label>
        ))}
      </fieldset>,
      renderChallengeError(strings, challenge),
      renderSubmit(strings.continue, isSubmitting || selected.value === ''),
    ]);
  };
});

/**
 * Approve the sign-in from an emailed link (spec/03 §4.21): send the link, then wait while the
 * controller polls; opening the link on any device continues the sign-in here.
 */
export const MagicLinkChallenge = defineChallenge<'magic_link'>('MagicLinkChallenge', (props) => {
  const wait = useCountdown(() => props.challenge.params.resendAllowedAt);
  return () => {
    const { challenge, strings, isSubmitting, submit } = props;
    const p = challenge.params;
    const seconds = wait();
    const destination = p.emailMasked ?? strings.yourEmail;
    return (
      <div data-kc-part="form" data-kc-challenge="magic_link" data-kc-status={p.isPending ? 'pending' : 'idle'}>
        {renderDescription(p.sent ? strings.magicLinkSent(destination) : strings.magicLinkCanSend(destination))}
        {p.isPending ? (
          <p data-kc-part="status" aria-live="polite">
            {strings.magicLinkWaiting}
          </p>
        ) : null}
        {renderChallengeError(strings, challenge)}
        <button
          data-kc-part={p.isPending ? 'secondary' : 'submit'}
          type="button"
          disabled={isSubmitting || seconds > 0}
          onClick={() => void submit({ kind: 'magicLinkSend' })}
        >
          {seconds > 0 ? strings.sendAnotherLinkIn(seconds) : p.isPending ? strings.sendAnotherLink : strings.sendLink}
        </button>
      </div>
    );
  };
});

/** Challenge types the web cannot answer in place (push enrollment is for phones, `select`, unknown). */
export const UnsupportedChallenge = defineChallenge<ChallengeType>('UnsupportedChallenge', (props) => () => {
  const { challenge, strings, isSubmitting, submit } = props;
  return (
    <div data-kc-part="form" data-kc-challenge={challenge.wireType}>
      {renderDescription(strings.unsupported(challenge.wireType))}
      {challenge.skippable ? renderSecondary(strings.notNow, () => void submit({ kind: 'skip' }), isSubmitting) : null}
    </div>
  );
});

/**
 * The captcha (spec/03 §4.22): the controller solves the ALTCHA puzzle by itself and continues, so
 * this only says what is happening. If the browser could not solve it (`captcha_failed`, shown by
 * `<SignIn>`), "Try again" solves it once more.
 */
export const CaptchaChallenge = defineChallenge<'captcha'>('CaptchaChallenge', (props) => () => {
  const { challenge, controller, strings, isSubmitting, verifying } = props;
  if (!challenge.supported) return <UnsupportedChallenge {...(props as ChallengeProps)} />;
  const busy = verifying === true || isSubmitting;
  return (
    <div data-kc-part="form" data-kc-challenge="captcha" data-kc-status={busy ? 'verifying' : 'idle'}>
      {busy ? (
        <p data-kc-part="status" role="status" aria-live="polite">
          {strings.captchaVerifying}
        </p>
      ) : (
        <button data-kc-part="submit" type="button" onClick={() => void controller.solveCaptcha(challenge)}>
          {strings.retry}
        </button>
      )}
    </div>
  );
});

export const defaultChallengeComponents: ChallengeComponents = {
  username: UsernameChallenge,
  password: PasswordChallenge,
  totp: TotpChallenge,
  otp: OtpChallenge,
  passkey: PasskeyChallenge,
  passkey_registration: PasskeyRegistrationChallenge,
  push: PushChallenge,
  push_enrollment: UnsupportedChallenge as Component<Partial<ChallengeProps<'push_enrollment'>>>,
  recovery_code: RecoveryCodeChallenge,
  update_password: UpdatePasswordChallenge,
  verify_email: VerifyEmailChallenge,
  terms: TermsChallenge,
  pin: PinChallenge,
  pin_setup: PinSetupChallenge,
  registration: RegistrationChallenge,
  organization_select: OrganizationSelectChallenge,
  magic_link: MagicLinkChallenge,
  captcha: CaptchaChallenge,
  select: UnsupportedChallenge as Component<Partial<ChallengeProps<'select'>>>,
  unknown: UnsupportedChallenge as Component<Partial<ChallengeProps<'unknown'>>>,
};
