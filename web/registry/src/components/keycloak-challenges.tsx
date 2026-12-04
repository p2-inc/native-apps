import { useEffect, useId, useState, type ComponentProps, type ComponentType, type ReactNode } from 'react';
import { Loader2Icon, MailIcon, ShieldCheckIcon, SmartphoneIcon } from 'lucide-react';
import {
  attributeAutocomplete,
  attributeInputType,
  challengeError,
  errorMessage,
  isChallengeLocked,
  millisUntil,
  type ChallengeOf,
} from '@p2-inc/keycloak-web';
import type { ChallengeComponents, ChallengeProps } from '@p2-inc/keycloak-web-react';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { cn } from '@/lib/utils';

/*
 * The sign-in challenges of @p2-inc/keycloak-web-react, styled with shadcn/ui. This file is yours:
 * change the markup, the classes and the copy. The flow logic stays in the package (`useLogin`,
 * `LoginController`), so Keycloak can change the flow without a release of your app.
 */

// ---------------------------------------------------------------------------------------------
// Building blocks

export function TextField({
  label,
  name,
  error,
  description,
  onValueChange,
  className,
  inputClassName,
  ...input
}: Omit<ComponentProps<typeof Input>, 'name'> & {
  /** Classes of the input; `className` goes to the field around the label and the input. */
  inputClassName?: string;
  label: ReactNode;
  name: string;
  error?: string | undefined;
  description?: ReactNode;
  onValueChange: (value: string) => void;
}) {
  const id = `kc${useId().replace(/:/g, '')}-${name}`;
  return (
    <div className={cn('grid gap-2', className)} data-invalid={error ? '' : undefined}>
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        name={name}
        onChange={(e) => onValueChange(e.target.value)}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : undefined}
        className={inputClassName}
        {...input}
      />
      {description && <p className="text-muted-foreground text-sm">{description}</p>}
      {error && (
        <p id={`${id}-error`} role="alert" className="text-destructive text-sm">
          {error}
        </p>
      )}
    </div>
  );
}

/** A native `<select>` that looks like `<Input>`: autofill and mobile pickers keep working. */
export function NativeSelect({ className, ...props }: ComponentProps<'select'>) {
  return (
    <select
      className={cn(
        'border-input dark:bg-input/30 h-9 w-full min-w-0 rounded-md border bg-transparent px-3 py-1 text-base shadow-xs outline-none md:text-sm',
        'focus-visible:border-ring focus-visible:ring-ring/50 focus-visible:ring-[3px] disabled:cursor-not-allowed disabled:opacity-50',
        'aria-invalid:border-destructive aria-invalid:ring-destructive/20 dark:aria-invalid:ring-destructive/40',
        props.multiple && 'h-auto py-2',
        className
      )}
      {...props}
    />
  );
}

export function ChallengeForm({ type, onSubmit, children }: { type: string; onSubmit: () => void; children: ReactNode }) {
  return (
    <form
      className="grid gap-4"
      data-kc-challenge={type}
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit();
      }}
    >
      {children}
    </form>
  );
}

export function SubmitButton({ children, busy, ...props }: ComponentProps<typeof Button> & { busy?: boolean }) {
  return (
    <Button type="submit" className="w-full" {...props}>
      {busy && <Loader2Icon className="animate-spin" />}
      {children}
    </Button>
  );
}

function SecondaryButton(props: ComponentProps<typeof Button>) {
  return <Button type="button" variant="outline" className="w-full" {...props} />;
}

function Description({ children }: { children: ReactNode }) {
  return <p className="text-muted-foreground text-sm">{children}</p>;
}

function ErrorText({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="text-destructive text-sm">
      {children}
    </p>
  );
}

/** Seconds until `instant` (epoch ms), ticking once a second. */
export function useCountdown(instant: number | undefined): number {
  // Read the clock on every render: a new instant counts from now, not from when the screen mounted.
  const [, setTick] = useState(0);
  useEffect(() => {
    if (millisUntil(instant) <= 0) return;
    const timer = setInterval(() => {
      setTick((t) => t + 1);
      if (millisUntil(instant) <= 0) clearInterval(timer);
    }, 1000);
    return () => clearInterval(timer);
  }, [instant]);
  return Math.ceil(millisUntil(instant) / 1000);
}

const code = (digits: number) => ({ inputMode: 'numeric', maxLength: digits, autoComplete: 'one-time-code', inputClassName: 'tracking-widest' }) as const;

// ---------------------------------------------------------------------------------------------
// One component per challenge type

export function UsernameChallenge({ challenge, challenges, controller, strings, isSubmitting, submit }: ChallengeProps<'username'>) {
  const [username, setUsername] = useState(challenge.params.hint ?? '');
  const passkey = challenges.find((c): c is ChallengeOf<'passkey'> => c.type === 'passkey' && c.params !== undefined);
  return (
    <ChallengeForm type="username" onSubmit={() => submit({ kind: 'username', username: username.trim() })}>
      <TextField
        label={challenge.label ?? (challenge.params.allowEmail ? strings.usernameOrEmail : strings.username)}
        name="username"
        value={username}
        onValueChange={setUsername}
        // `webauthn` lets the browser offer passkeys in this field's autofill (conditional mediation).
        autoComplete={passkey?.params?.discoverable ? 'username webauthn' : 'username'}
        autoFocus
        disabled={isSubmitting}
        error={challengeError(strings, challenge)}
      />
      <SubmitButton busy={isSubmitting} disabled={isSubmitting || username.trim().length === 0}>
        {strings.continue}
      </SubmitButton>
      {passkey && (
        <SecondaryButton onClick={() => void controller.usePasskey(passkey)} disabled={isSubmitting}>
          {strings.continueWithPasskey}
        </SecondaryButton>
      )}
    </ChallengeForm>
  );
}

export function PasswordChallenge({ challenge, context, strings, isSubmitting, submit }: ChallengeProps<'password'>) {
  const [password, setPassword] = useState('');
  return (
    <ChallengeForm type="password" onSubmit={() => submit({ kind: 'password', password })}>
      {/* A username field password managers can pair the password with. */}
      {context.username && <input type="text" name="username" autoComplete="username" value={context.username} readOnly hidden />}
      <TextField
        label={challenge.label ?? strings.password}
        name="password"
        type="password"
        value={password}
        onValueChange={setPassword}
        autoComplete="current-password"
        autoFocus
        disabled={isSubmitting}
        error={challengeError(strings, challenge)}
      />
      <SubmitButton busy={isSubmitting} disabled={isSubmitting || password.length === 0}>
        {strings.signIn}
      </SubmitButton>
    </ChallengeForm>
  );
}

export function TotpChallenge({ challenge, strings, isSubmitting, submit }: ChallengeProps<'totp'>) {
  const [value, setValue] = useState('');
  // Only with a choice to make: one authenticator needs no credential_id.
  const choice = challenge.params.credentials.length > 1;
  const [credentialId, setCredentialId] = useState(choice ? challenge.params.credentials[0]?.id : undefined);
  return (
    <ChallengeForm type="totp" onSubmit={() => submit({ kind: 'totp', code: value, ...(credentialId ? { credentialId } : {}) })}>
      <Description>{strings.enterTotp(challenge.params.digits)}</Description>
      {choice && (
        <NativeSelect aria-label={strings.authenticatorCode} value={credentialId} onChange={(e) => setCredentialId(e.target.value)} disabled={isSubmitting}>
          {challenge.params.credentials.map((c) => (
            <option key={c.id} value={c.id}>
              {c.label}
            </option>
          ))}
        </NativeSelect>
      )}
      <TextField
        label={challenge.label ?? strings.authenticatorCode}
        name="totp"
        value={value}
        onValueChange={setValue}
        {...code(challenge.params.digits)}
        autoFocus
        disabled={isSubmitting}
        error={challengeError(strings, challenge)}
      />
      <SubmitButton busy={isSubmitting} disabled={isSubmitting || value.length === 0}>
        {strings.verify}
      </SubmitButton>
    </ChallengeForm>
  );
}

export function OtpChallenge({ challenge, strings, isSubmitting, submit }: ChallengeProps<'otp'>) {
  const [value, setValue] = useState('');
  const p = challenge.params;
  const wait = useCountdown(p.resendAllowedAt);
  const destination = p.destinationMasked ?? (p.channel === 'sms' ? strings.yourPhone : strings.yourEmail);
  return (
    <ChallengeForm type="otp" onSubmit={() => (p.sent ? submit({ kind: 'otp', code: value }) : submit({ kind: 'otpResend' }))}>
      <Description>{p.sent ? strings.weSentCode(p.digits, destination) : strings.weCanSendCode(p.digits, destination)}</Description>
      {p.sent && (
        <TextField
          label={challenge.label ?? (p.channel === 'sms' ? strings.textMessageCode : strings.emailCode)}
          name="otp"
          value={value}
          onValueChange={setValue}
          {...code(p.digits)}
          autoFocus
          disabled={isSubmitting}
          error={challengeError(strings, challenge)}
        />
      )}
      {p.sent ? (
        <>
          <SubmitButton busy={isSubmitting} disabled={isSubmitting || value.length === 0}>
            {strings.verify}
          </SubmitButton>
          <Button type="button" variant="link" onClick={() => void submit({ kind: 'otpResend' })} disabled={isSubmitting || wait > 0}>
            {wait > 0 ? strings.resendCodeIn(wait) : strings.resendCode}
          </Button>
        </>
      ) : (
        <SubmitButton busy={isSubmitting} disabled={isSubmitting || wait > 0}>
          {strings.sendCode}
        </SubmitButton>
      )}
    </ChallengeForm>
  );
}

export function PasskeyChallenge({ challenge, controller, strings, isSubmitting }: ChallengeProps<'passkey'>) {
  return (
    <div className="grid gap-4" data-kc-challenge="passkey">
      <Description>{challenge.label ?? strings.passkeyTitle}</Description>
      {challenge.error && <ErrorText>{challengeError(strings, challenge)}</ErrorText>}
      <Button type="button" className="w-full" disabled={isSubmitting || challenge.params === undefined} onClick={() => void controller.usePasskey(challenge)}>
        {isSubmitting && <Loader2Icon className="animate-spin" />}
        {strings.continueWithPasskey}
      </Button>
    </div>
  );
}

export function PasskeyRegistrationChallenge({ challenge, controller, strings, isSubmitting, submit }: ChallengeProps<'passkey_registration'>) {
  const [label, setLabel] = useState('');
  return (
    <ChallengeForm type="passkey_registration" onSubmit={() => void controller.registerPasskey(challenge, label.trim() || undefined)}>
      <Description>{challenge.label ?? strings.createAPasskey}</Description>
      <TextField label={strings.passkeyName} name="label" value={label} onValueChange={setLabel} disabled={isSubmitting} error={challengeError(strings, challenge)} />
      <SubmitButton busy={isSubmitting} disabled={isSubmitting || challenge.params === undefined}>
        {strings.createPasskey}
      </SubmitButton>
      {challenge.skippable && (
        <SecondaryButton onClick={() => void submit({ kind: 'skip' })} disabled={isSubmitting}>
          {strings.notNow}
        </SecondaryButton>
      )}
    </ChallengeForm>
  );
}

export function PushChallenge({ challenge, strings, isSubmitting, submit }: ChallengeProps<'push'>) {
  const p = challenge.params;
  const device = p.devices[0] ?? 'your phone';
  const wait = useCountdown(p.resendAllowedAt);
  return (
    <div className="grid gap-4" data-kc-challenge="push" data-kc-status={p.status ?? (p.sent ? 'pending' : 'idle')}>
      <div className="flex items-start gap-3">
        <SmartphoneIcon className="text-muted-foreground mt-0.5 size-5 shrink-0" />
        <Description>{p.sent ? strings.pushSent(device) : strings.pushCanSend(device)}</Description>
      </div>
      {p.isPending && p.userVerificationNumber && (
        <p className="text-center text-4xl font-semibold tabular-nums" aria-live="polite">
          <span className="sr-only">{strings.pushChooseNumber(p.userVerificationNumber)}</span>
          <span aria-hidden>{p.userVerificationNumber}</span>
        </p>
      )}
      {p.isPending && (
        <p className="text-muted-foreground flex items-center gap-2 text-sm" aria-live="polite">
          <Loader2Icon className="size-4 animate-spin" />
          {strings.pushWaiting}
        </p>
      )}
      {challenge.error && <ErrorText>{challengeError(strings, challenge)}</ErrorText>}
      <Button type="button" variant={p.isPending ? 'outline' : 'default'} className="w-full" disabled={isSubmitting || wait > 0} onClick={() => void submit({ kind: 'pushResend' })}>
        {wait > 0 ? strings.resendCodeIn(wait) : strings.sendRequest}
      </Button>
    </div>
  );
}

export function RecoveryCodeChallenge({ challenge, strings, isSubmitting, submit }: ChallengeProps<'recovery_code'>) {
  const [value, setValue] = useState('');
  const remaining = challenge.params.remaining;
  return (
    <ChallengeForm type="recovery_code" onSubmit={() => submit({ kind: 'recoveryCode', code: value.trim() })}>
      {remaining !== undefined && <Description>{strings.recoveryCodeLeft(remaining)}</Description>}
      <TextField
        label={challenge.label ?? strings.recoveryCode}
        name="recovery_code"
        value={value}
        onValueChange={setValue}
        autoComplete="one-time-code"
        autoFocus
        disabled={isSubmitting}
        error={challengeError(strings, challenge)}
      />
      <SubmitButton busy={isSubmitting} disabled={isSubmitting || value.trim().length === 0}>
        {strings.verify}
      </SubmitButton>
    </ChallengeForm>
  );
}

function PasswordHints({ hints }: { hints: string[] }) {
  if (hints.length === 0) return null;
  return (
    <ul className="text-muted-foreground list-disc space-y-1 pl-5 text-sm">
      {hints.map((h) => (
        <li key={h}>{h}</li>
      ))}
    </ul>
  );
}

export function UpdatePasswordChallenge({ challenge, context, strings, isSubmitting, submit }: ChallengeProps<'update_password'>) {
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const offerLogout = challenge.params.logoutOtherSessions !== undefined;
  const [logoutOthers, setLogoutOthers] = useState(challenge.params.logoutOtherSessions ?? false);
  const mismatch = confirm.length > 0 && confirm !== password;
  return (
    <ChallengeForm
      type="update_password"
      onSubmit={() => submit({ kind: 'updatePassword', password, confirm, ...(offerLogout ? { logoutOtherSessions: logoutOthers } : {}) })}
    >
      <Description>{challenge.label ?? strings.chooseNewPassword}</Description>
      <input type="text" name="username" autoComplete="username" value={challenge.params.username ?? context.username ?? ''} readOnly hidden />
      <PasswordHints hints={challenge.params.hints} />
      <TextField label={strings.newPassword} name="password" type="password" value={password} onValueChange={setPassword} autoComplete="new-password" autoFocus disabled={isSubmitting} error={challengeError(strings, challenge)} />
      <TextField
        label={strings.confirmNewPassword}
        name="password_confirm"
        type="password"
        value={confirm}
        onValueChange={setConfirm}
        autoComplete="new-password"
        disabled={isSubmitting}
        error={mismatch ? strings.passwordsDoNotMatch : undefined}
      />
      {offerLogout && (
        <Label className="font-normal">
          <Checkbox checked={logoutOthers} onCheckedChange={(checked) => setLogoutOthers(checked === true)} disabled={isSubmitting} />
          {strings.logoutOtherSessions}
        </Label>
      )}
      <SubmitButton busy={isSubmitting} disabled={isSubmitting || password.length === 0 || mismatch || confirm.length === 0}>
        {strings.updatePassword}
      </SubmitButton>
      {challenge.skippable && (
        <SecondaryButton onClick={() => void submit({ kind: 'skip' })} disabled={isSubmitting}>
          {strings.cancel}
        </SecondaryButton>
      )}
    </ChallengeForm>
  );
}

export function VerifyEmailChallenge({ challenge, strings, isSubmitting, submit }: ChallengeProps<'verify_email'>) {
  const [value, setValue] = useState('');
  const p = challenge.params;
  const wait = useCountdown(p.resendAllowedAt);
  return (
    <ChallengeForm type="verify_email" onSubmit={() => (p.sent ? submit({ kind: 'verifyEmail', code: value }) : submit({ kind: 'verifyEmailResend' }))}>
      <Description>{p.sent ? strings.weSentEmailCode(p.digits, p.emailMasked ?? '') : strings.verifyEmail}</Description>
      {p.sent && (
        <TextField label={strings.code} name="code" value={value} onValueChange={setValue} {...code(p.digits)} autoFocus disabled={isSubmitting} error={challengeError(strings, challenge)} />
      )}
      {p.sent ? (
        <SubmitButton busy={isSubmitting} disabled={isSubmitting || value.length === 0}>
          {strings.verify}
        </SubmitButton>
      ) : (
        <SubmitButton busy={isSubmitting} disabled={isSubmitting || wait > 0}>
          {strings.sendCode}
        </SubmitButton>
      )}
      {p.sent && (
        <Button type="button" variant="link" onClick={() => void submit({ kind: 'verifyEmailResend' })} disabled={isSubmitting || wait > 0}>
          {wait > 0 ? strings.resendCodeIn(wait) : strings.resendCode}
        </Button>
      )}
      {challenge.skippable && (
        <SecondaryButton onClick={() => void submit({ kind: 'skip' })} disabled={isSubmitting}>
          {strings.notNow}
        </SecondaryButton>
      )}
    </ChallengeForm>
  );
}

export function TermsChallenge({ challenge, strings, isSubmitting, submit }: ChallengeProps<'terms'>) {
  const p = challenge.params;
  return (
    <div className="grid gap-4" data-kc-challenge="terms">
      <Description>{challenge.label ?? strings.terms}</Description>
      {p.text && <div className="bg-muted max-h-64 overflow-y-auto rounded-md p-3 text-sm whitespace-pre-wrap">{p.text}</div>}
      {p.url && (
        <a className="text-sm underline underline-offset-4" href={p.url} target="_blank" rel="noreferrer">
          {strings.readFullTerms}
        </a>
      )}
      <div className="grid grid-cols-2 gap-2">
        <Button type="button" variant="outline" disabled={isSubmitting} onClick={() => void submit({ kind: 'terms', accepted: false })}>
          {strings.decline}
        </Button>
        <Button type="button" disabled={isSubmitting} onClick={() => void submit({ kind: 'terms', accepted: true })}>
          {strings.accept}
        </Button>
      </div>
    </div>
  );
}

const pin = (length: number) => ({ type: 'password', inputMode: 'numeric', maxLength: length, autoComplete: 'off', inputClassName: 'tracking-[0.5em]' }) as const;

export function PinChallenge({ challenge, strings, isSubmitting, submit }: ChallengeProps<'pin'>) {
  const [value, setValue] = useState('');
  const locked = isChallengeLocked(challenge);
  return (
    <ChallengeForm type="pin" onSubmit={() => submit({ kind: 'pin', pin: value })}>
      <Description>{strings.pinSubtitle(challenge.params.length)}</Description>
      <TextField
        label={challenge.label ?? strings.pinTitle}
        name="pin"
        value={value}
        onValueChange={setValue}
        {...pin(challenge.params.length)}
        autoFocus
        disabled={isSubmitting || locked}
        error={challengeError(strings, challenge)}
      />
      <SubmitButton busy={isSubmitting} disabled={isSubmitting || locked || value.length !== challenge.params.length}>
        {strings.continue}
      </SubmitButton>
    </ChallengeForm>
  );
}

export function PinSetupChallenge({ challenge, strings, isSubmitting, submit }: ChallengeProps<'pin_setup'>) {
  const [value, setValue] = useState('');
  const [confirm, setConfirm] = useState('');
  const length = challenge.params.length;
  return (
    <ChallengeForm type="pin_setup" onSubmit={() => submit({ kind: 'pinSetup', pin: value, confirm })}>
      <Description>{strings.pinChooseSubtitle(length)}</Description>
      <TextField label={strings.pinChooseTitle} name="pin" value={value} onValueChange={setValue} {...pin(length)} autoFocus disabled={isSubmitting} error={challengeError(strings, challenge)} />
      <TextField label={strings.pinConfirm} name="pin_confirm" value={confirm} onValueChange={setConfirm} {...pin(length)} disabled={isSubmitting} />
      <SubmitButton busy={isSubmitting} disabled={isSubmitting || value.length !== length || confirm.length !== length}>
        {strings.continue}
      </SubmitButton>
      {challenge.skippable && (
        <SecondaryButton onClick={() => void submit({ kind: 'skip' })} disabled={isSubmitting}>
          {strings.notNow}
        </SecondaryButton>
      )}
    </ChallengeForm>
  );
}

/** New-user registration: the realm's user-profile fields, then the password. */
export function RegistrationChallenge({ challenge, strings, isSubmitting, submit }: ChallengeProps<'registration'>) {
  const p = challenge.params;
  const [values, setValues] = useState<Record<string, string>>(() => Object.fromEntries(p.attributes.map((a) => [a.name, a.defaultValue ?? ''])));
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const selectId = useId();
  const set = (name: string) => (value: string) => setValues((v) => ({ ...v, [name]: value }));
  const fieldError = (name: string) => p.fieldErrors[name]?.join(' ');
  const missing = p.attributes.some((a) => a.required && (values[a.name] ?? '').trim().length === 0);
  return (
    <ChallengeForm
      type="registration"
      onSubmit={() =>
        submit({ kind: 'registration', attributes: Object.fromEntries(Object.entries(values).map(([k, v]) => [k, v.trim()])), password, confirm })
      }
    >
      {challenge.error && challenge.error.code !== 'invalid_profile' && <ErrorText>{errorMessage(strings, challenge.error.code, challenge.error.message)}</ErrorText>}
      {p.attributes.map((a, index) =>
        a.inputType === 'select' && a.options.length > 0 ? (
          <div key={a.name} className="grid gap-2">
            <Label htmlFor={`${selectId}-${a.name}`}>{a.displayName}</Label>
            <NativeSelect
              id={`${selectId}-${a.name}`}
              name={a.name}
              value={values[a.name]}
              onChange={(e) => set(a.name)(e.target.value)}
              disabled={isSubmitting}
              required={a.required}
              aria-invalid={fieldError(a.name) ? true : undefined}
            >
              <option value="" />
              {a.options.map((o) => (
                <option key={o} value={o}>
                  {o}
                </option>
              ))}
            </NativeSelect>
            {fieldError(a.name) && <ErrorText>{fieldError(a.name)}</ErrorText>}
          </div>
        ) : (
          <TextField
            key={a.name}
            label={a.displayName}
            name={a.name}
            type={attributeInputType(a.inputType, a.name)}
            value={values[a.name] ?? ''}
            onValueChange={set(a.name)}
            autoComplete={attributeAutocomplete(a.name) ?? 'off'}
            autoFocus={index === 0}
            disabled={isSubmitting}
            error={fieldError(a.name)}
          />
        )
      )}
      <PasswordHints hints={p.passwordHints} />
      <TextField label={strings.password} name="password" type="password" value={password} onValueChange={setPassword} autoComplete="new-password" disabled={isSubmitting} error={fieldError('password')} />
      <TextField
        label={strings.confirmPassword}
        name="password_confirm"
        type="password"
        value={confirm}
        onValueChange={setConfirm}
        autoComplete="new-password"
        disabled={isSubmitting}
        error={confirm.length > 0 && confirm !== password ? strings.passwordsDoNotMatch : fieldError('password_confirm')}
      />
      <SubmitButton busy={isSubmitting} disabled={isSubmitting || missing || password.length === 0 || confirm !== password}>
        {strings.createAccount}
      </SubmitButton>
    </ChallengeForm>
  );
}

/** Organization choice (keycloak-orgs, spec/03 §4.20): asked when the user belongs to several. */
export function OrganizationSelectChallenge({ challenge, strings, isSubmitting, submit }: ChallengeProps<'organization_select'>) {
  const p = challenge.params;
  const [selected, setSelected] = useState(p.activeId ?? p.organizations[0]?.id ?? '');
  const name = `kc${useId().replace(/:/g, '')}-organization`;
  const error = challengeError(strings, challenge);
  return (
    <ChallengeForm type="organization_select" onSubmit={() => submit({ kind: 'organizationSelect', organizationId: selected })}>
      <Description>{strings.chooseOrganizationSubtitle}</Description>
      <fieldset className="grid gap-2" disabled={isSubmitting} aria-invalid={error ? true : undefined}>
        <legend className="mb-2 text-sm leading-none font-medium">{challenge.label ?? strings.chooseOrganization}</legend>
        {p.organizations.map((o) => (
          <Label
            key={o.id}
            data-kc-organization={o.id}
            className={cn('rounded-md border px-3 py-2.5 font-normal', selected === o.id && 'border-primary bg-accent')}
          >
            <input type="radio" className="accent-primary size-4" name={name} value={o.id} checked={selected === o.id} onChange={() => setSelected(o.id)} />
            {o.displayName ?? o.name}
          </Label>
        ))}
      </fieldset>
      {error && <ErrorText>{error}</ErrorText>}
      <SubmitButton busy={isSubmitting} disabled={isSubmitting || selected === ''}>
        {strings.continue}
      </SubmitButton>
    </ChallengeForm>
  );
}

/** Emailed sign-in link (keycloak-magic-link, spec/03 §4.21). The LoginController polls while it is pending. */
export function MagicLinkChallenge({ challenge, strings, isSubmitting, submit }: ChallengeProps<'magic_link'>) {
  const p = challenge.params;
  const wait = useCountdown(p.resendAllowedAt);
  const destination = p.emailMasked ?? strings.yourEmail;
  return (
    <div className="grid gap-4" data-kc-challenge="magic_link" data-kc-status={p.isPending ? 'pending' : 'idle'}>
      <div className="flex items-start gap-3">
        <MailIcon className="text-muted-foreground mt-0.5 size-5 shrink-0" />
        <Description>{p.sent ? strings.magicLinkSent(destination) : strings.magicLinkCanSend(destination)}</Description>
      </div>
      {p.isPending && (
        <p className="text-muted-foreground flex items-center gap-2 text-sm" aria-live="polite">
          <Loader2Icon className="size-4 animate-spin" />
          {strings.magicLinkWaiting}
        </p>
      )}
      {challenge.error && <ErrorText>{challengeError(strings, challenge)}</ErrorText>}
      <Button type="button" variant={p.isPending ? 'outline' : 'default'} className="w-full" disabled={isSubmitting || wait > 0} onClick={() => void submit({ kind: 'magicLinkSend' })}>
        {wait > 0 ? strings.sendAnotherLinkIn(wait) : p.isPending ? strings.sendAnotherLink : strings.sendLink}
      </Button>
    </div>
  );
}

/**
 * The captcha (spec/03 §4.22): the controller solves the ALTCHA puzzle by itself and continues, so
 * this only says what is happening; "Try again" solves it once more after `captcha_failed`.
 */
export function CaptchaChallenge(props: ChallengeProps<'captcha'>) {
  const { challenge, controller, strings, isSubmitting, verifying } = props;
  if (!challenge.supported) return <UnsupportedChallenge {...(props as unknown as ChallengeProps)} />;
  const busy = verifying === true || isSubmitting;
  return (
    <div className="grid gap-4" data-kc-challenge="captcha" data-kc-status={busy ? 'verifying' : 'idle'}>
      {busy ? (
        <p className="text-muted-foreground flex items-center justify-center gap-2 text-sm" role="status" aria-live="polite">
          <Loader2Icon className="size-4 animate-spin" />
          {strings.captchaVerifying}
        </p>
      ) : (
        <Button type="button" className="w-full" onClick={() => void controller.solveCaptcha(challenge)}>
          <ShieldCheckIcon />
          {strings.retry}
        </Button>
      )}
    </div>
  );
}

/** Challenge types the web cannot answer in place (push enrollment is for phones, `select`, unknown). */
export function UnsupportedChallenge({ challenge, strings, isSubmitting, submit }: ChallengeProps) {
  return (
    <div className="grid gap-4" data-kc-challenge={challenge.wireType}>
      <Description>{strings.unsupported(challenge.wireType)}</Description>
      {challenge.skippable && (
        <SecondaryButton onClick={() => void submit({ kind: 'skip' })} disabled={isSubmitting}>
          {strings.notNow}
        </SecondaryButton>
      )}
    </div>
  );
}

export const challengeComponents: ChallengeComponents = {
  username: UsernameChallenge,
  password: PasswordChallenge,
  totp: TotpChallenge,
  otp: OtpChallenge,
  passkey: PasskeyChallenge,
  passkey_registration: PasskeyRegistrationChallenge,
  push: PushChallenge,
  push_enrollment: UnsupportedChallenge as ComponentType<ChallengeProps<'push_enrollment'>>,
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
  select: UnsupportedChallenge as ComponentType<ChallengeProps<'select'>>,
  unknown: UnsupportedChallenge as ComponentType<ChallengeProps<'unknown'>>,
};
