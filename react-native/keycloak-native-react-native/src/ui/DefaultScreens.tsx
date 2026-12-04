import { useEffect, useRef, useState, type ReactNode } from 'react';
import {
  ActivityIndicator,
  Linking,
  Pressable,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
  type TextInputProps,
} from 'react-native';
import {
  ChallengeErrorCode,
  isChallengeLocked,
  millisUntil,
  organizationLabel,
  type Challenge,
  type ChallengeAnswer,
  type ChallengeOf,
  type ChallengeType,
  type FlowContext,
  type RedirectToWebRequest,
} from '../model';
import type { NativeLoginStrings } from './strings';

/**
 * What a challenge screen gets (spec/05 §4): the challenge, the set it belongs to, the flow context
 * and the actions it may trigger, the twin of `ChallengePresentationContext` in the native UI layers.
 * Replacement screens are plain components built from these props.
 */
export interface ChallengePresentationProps<
  T extends ChallengeType = ChallengeType,
> {
  challenge: ChallengeOf<T>;
  challenges: Challenge[];
  /** Entries of the set other than this one, in server order. */
  alternatives: Challenge[];
  flowContext: FlowContext;
  isSubmitting: boolean;
  /**
   * `true` while a `captcha` puzzle is being solved in native code (spec/03 §4.22); the default
   * screen shows "Verifying you're not a bot…".
   */
  isVerifying: boolean;
  /** The step is a step-up / re-authentication (`context.step_up`). */
  isStepUp: boolean;
  /** The default `username` and `password` screens show "Use a saved password". */
  offersSavedPasswords: boolean;
  strings: NativeLoginStrings;
  submit(answer: ChallengeAnswer): void;
  /** Runs the platform passkey prompt for a `passkey` challenge and submits the assertion. */
  usePasskey(preferImmediatelyAvailableCredentials?: boolean): void;
  /** Runs the platform registration for a `passkey_registration` challenge and submits it. */
  registerPasskey(label?: string): void;
  /** Enrolls this device on a `push_enrollment` challenge with the screen's `pushRegistration`. */
  enrollPush(deviceLabel: string): void;
  /**
   * Solves a `captcha` challenge's puzzle in native code and submits it (spec/03 §4.22). A screen
   * calls it on mount and aborts `signal` on unmount, which stops the native search.
   */
  solveCaptcha(signal?: AbortSignal): void;
  /**
   * Shows the system sheet of saved passwords; on a `username` challenge the picked password also
   * answers the `password` challenge that follows.
   */
  useSavedPassword(): void;
  /** Show another entry of the current set instead. */
  switchTo(other: Challenge): void;
  cancel(): void;
}

/** Replacement screens by challenge type. */
export type ChallengePresenters = {
  [K in ChallengeType]?: React.ComponentType<ChallengePresentationProps<K>>;
};

/** Input of a chooser (the "Try another way" list). */
export interface ChallengeChooserProps {
  current: Challenge;
  alternatives: Challenge[];
  strings: NativeLoginStrings;
  select(challenge: Challenge): void;
}

/** Routes a challenge to its default screen (spec/05 §4 "Provided default screens"). */
export function DefaultChallengeScreen(props: ChallengePresentationProps) {
  const p = props as any;
  switch (props.challenge.type) {
    case 'username':
      return <UsernameScreen {...p} />;
    case 'password':
      return <PasswordScreen {...p} />;
    case 'totp':
      return <TotpScreen {...p} />;
    case 'otp':
      return <OtpScreen {...p} />;
    case 'passkey':
      return <PasskeyScreen {...p} />;
    case 'passkey_registration':
      return <PasskeyRegistrationScreen {...p} />;
    case 'update_password':
      return <UpdatePasswordScreen {...p} />;
    case 'verify_email':
      return <VerifyEmailScreen {...p} />;
    case 'terms':
      return <TermsScreen {...p} />;
    case 'recovery_code':
      return <RecoveryCodeScreen {...p} />;
    case 'push':
      return <PushScreen {...p} />;
    case 'push_enrollment':
      return <PushEnrollmentScreen {...p} />;
    case 'pin':
      return <PinScreen {...p} />;
    case 'pin_setup':
      return <PinSetupScreen {...p} />;
    case 'organization_select':
      return <OrganizationSelectScreen {...p} />;
    case 'magic_link':
      return <MagicLinkScreen {...p} />;
    case 'captcha':
      // A vendor (or puzzle) this version cannot solve is answered by updating the app.
      return props.challenge.type === 'captcha' &&
        props.challenge.params.puzzle !== undefined ? (
        <CaptchaScreen {...p} />
      ) : (
        <UnsupportedScreen {...props} />
      );
    default:
      return <UnsupportedScreen {...props} />;
  }
}

// MARK: - Building blocks

/** Shared frame: title, context line, the descriptor's error and attempts left, content, cancel. */
export function ChallengeFrame({
  presentation,
  title,
  subtitle,
  errorText,
  children,
}: {
  presentation: ChallengePresentationProps;
  title: string;
  subtitle?: string;
  /** Replaces the descriptor's `error.message` (screens that localize known error codes). */
  errorText?: string;
  children?: ReactNode;
}) {
  const { flowContext, challenge, strings } = presentation;
  const name = flowContext.displayName ?? flowContext.username;
  return (
    <View style={styles.screen}>
      <Text style={styles.title} accessibilityRole="header">
        {title}
      </Text>
      {flowContext.username !== undefined && name !== undefined && (
        <Text style={styles.body}>
          {presentation.isStepUp
            ? strings.confirmItsYou(name)
            : strings.signingInAs(name)}
        </Text>
      )}
      {subtitle !== undefined && <Text style={styles.caption}>{subtitle}</Text>}
      {challenge.error !== undefined && (
        <Text style={styles.error} accessibilityRole="alert" testID="kc-error">
          {errorText ?? challenge.error.message ?? challenge.error.code}
        </Text>
      )}
      {challenge.error !== undefined &&
        // A locked credential (spec/03 §4.17) has no attempts left to count.
        !isChallengeLocked(challenge) &&
        challenge.retry?.remaining !== undefined && (
          // spec/03 §3.3: attempts left before brute-force protection locks the account.
          <Text style={styles.caption} testID="kc-retry">
            {strings.attemptsLeft(challenge.retry.remaining)}
          </Text>
        )}
      {children}
      <SecondaryButton
        title={strings.cancel}
        onPress={presentation.cancel}
        disabled={presentation.isSubmitting}
        testID="kc-cancel"
      />
    </View>
  );
}

export function PrimaryButton({
  title,
  onPress,
  disabled,
  busy,
  destructive,
  testID,
}: {
  title: string;
  onPress: () => void;
  disabled?: boolean;
  busy?: boolean;
  destructive?: boolean;
  testID?: string;
}) {
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityState={{ disabled: disabled === true, busy: busy === true }}
      disabled={disabled}
      onPress={onPress}
      style={({ pressed }) => [
        styles.button,
        destructive === true && styles.buttonDestructive,
        disabled === true && styles.buttonDisabled,
        pressed && styles.buttonPressed,
      ]}
      testID={testID}
    >
      {busy === true ? (
        <ActivityIndicator color="#ffffff" />
      ) : (
        <Text style={styles.buttonText}>{title}</Text>
      )}
    </Pressable>
  );
}

export function SecondaryButton({
  title,
  onPress,
  disabled,
  destructive,
  testID,
}: {
  title: string;
  onPress: () => void;
  disabled?: boolean;
  destructive?: boolean;
  testID?: string;
}) {
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityState={{ disabled: disabled === true }}
      disabled={disabled}
      onPress={onPress}
      style={[
        styles.secondaryButton,
        disabled === true && styles.buttonDisabled,
      ]}
      testID={testID}
    >
      <Text
        style={[
          styles.secondaryButtonText,
          destructive === true && styles.destructiveText,
        ]}
      >
        {title}
      </Text>
    </Pressable>
  );
}

function Field({
  label,
  testID,
  ...input
}: TextInputProps & { label: string; testID: string }) {
  return (
    <View style={styles.field}>
      <Text style={styles.label}>{label}</Text>
      <TextInput
        style={[styles.input, input.editable === false && styles.readOnly]}
        autoCapitalize="none"
        autoCorrect={false}
        accessibilityLabel={label}
        testID={testID}
        {...input}
      />
    </View>
  );
}

/**
 * The account the password belongs to, read-only with the username content type. Keycloak asks for
 * the username and the password on separate screens; password managers pair a password with the
 * username field on the same screen, so without it they cannot match or save the entry.
 */
function AutofillUsernameField({
  username,
  strings,
}: {
  username?: string;
  strings: NativeLoginStrings;
}) {
  if (username === undefined) return null;
  return (
    <Field
      label={strings.username}
      value={username}
      editable={false}
      autoComplete="username"
      textContentType="username"
      testID="kc-autofill-username"
    />
  );
}

function SavedPasswordButton({
  presentation,
}: {
  presentation: ChallengePresentationProps;
}) {
  if (!presentation.offersSavedPasswords) return null;
  return (
    <SecondaryButton
      title={presentation.strings.useSavedPassword}
      onPress={presentation.useSavedPassword}
      disabled={presentation.isSubmitting}
      testID="kc-use-saved-password"
    />
  );
}

/** The current time, ticking every second while `active`, for resend cooldowns. */
export function useNow(active = true): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return undefined;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [active]);
  return now;
}

/** Whole seconds until `instant` (epoch milliseconds), rounded up; zero when past or absent. */
function secondsUntil(instant: number | undefined, now: number): number {
  return Math.ceil(millisUntil(instant, now) / 1000);
}

const digitsOnly = (text: string, max: number) =>
  text.replace(/\D/g, '').slice(0, max);

// MARK: - Screens

export function UsernameScreen(
  presentation: ChallengePresentationProps<'username'>
) {
  const { challenge, isSubmitting, strings, submit } = presentation;
  const allowEmail = challenge.params.allowEmail;
  const [username, setUsername] = useState(challenge.params.hint ?? '');
  const valid = username.trim().length > 0;
  const send = () => {
    if (valid && !isSubmitting)
      submit({ kind: 'username', username: username.trim() });
  };
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.signIn}
      subtitle={allowEmail ? strings.usernameOrEmail : strings.username}
    >
      <Field
        label={strings.username}
        value={username}
        onChangeText={setUsername}
        autoComplete={allowEmail ? 'email' : 'username'}
        textContentType="username"
        keyboardType={allowEmail ? 'email-address' : 'default'}
        returnKeyType="next"
        onSubmitEditing={send}
        editable={!isSubmitting}
        testID="kc-username"
      />
      <PrimaryButton
        title={strings.continue}
        onPress={send}
        disabled={!valid || isSubmitting}
        busy={isSubmitting}
        testID="kc-username-submit"
      />
      <SavedPasswordButton
        presentation={presentation as ChallengePresentationProps}
      />
    </ChallengeFrame>
  );
}

export function PasswordScreen(
  presentation: ChallengePresentationProps<'password'>
) {
  const { flowContext, isSubmitting, strings, submit } = presentation;
  const [password, setPassword] = useState('');
  const valid = password.length > 0;
  const send = () => {
    if (valid && !isSubmitting) submit({ kind: 'password', password });
  };
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.enterPassword}
    >
      <AutofillUsernameField
        username={flowContext.username}
        strings={strings}
      />
      <Field
        label={strings.password}
        value={password}
        onChangeText={setPassword}
        secureTextEntry
        autoComplete="current-password"
        textContentType="password"
        returnKeyType="go"
        onSubmitEditing={send}
        editable={!isSubmitting}
        autoFocus
        testID="kc-password"
      />
      <PrimaryButton
        title={strings.signIn}
        onPress={send}
        disabled={!valid || isSubmitting}
        busy={isSubmitting}
        testID="kc-password-submit"
      />
      <SavedPasswordButton
        presentation={presentation as ChallengePresentationProps}
      />
    </ChallengeFrame>
  );
}

export function TotpScreen(presentation: ChallengePresentationProps<'totp'>) {
  const { challenge, isSubmitting, strings, submit } = presentation;
  const { digits, credentials } = challenge.params;
  const [code, setCode] = useState('');
  // `undefined`: the user's default authenticator (no `credential_id`).
  const [credentialId, setCredentialId] = useState<string | undefined>();
  const valid = code.length === digits;
  const send = () => {
    if (valid && !isSubmitting) submit({ kind: 'totp', code, credentialId });
  };
  const choices = [
    { id: undefined, label: strings.defaultAuthenticator },
    ...credentials.map((c) => ({
      id: c.id as string | undefined,
      label: c.label.length > 0 ? c.label : c.id,
    })),
  ];
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.authenticatorCode}
      subtitle={strings.enterTotp(digits)}
    >
      {credentials.length > 1 && (
        <View style={styles.picker} accessibilityLabel={strings.authenticator}>
          {choices.map((c) => (
            <Pressable
              key={c.id ?? ''}
              accessibilityRole="radio"
              accessibilityState={{ selected: c.id === credentialId }}
              onPress={() => setCredentialId(c.id)}
              style={[
                styles.chip,
                c.id === credentialId && styles.chipSelected,
              ]}
              testID={`kc-totp-credential-${c.id ?? 'default'}`}
            >
              <Text>{c.label}</Text>
            </Pressable>
          ))}
        </View>
      )}
      <Field
        label={strings.code}
        value={code}
        onChangeText={(t) => setCode(digitsOnly(t, digits))}
        keyboardType="number-pad"
        autoComplete="one-time-code"
        textContentType="oneTimeCode"
        maxLength={digits}
        onSubmitEditing={send}
        editable={!isSubmitting}
        autoFocus
        style={[styles.input, styles.code]}
        testID="kc-totp"
      />
      <PrimaryButton
        title={strings.verify}
        onPress={send}
        disabled={!valid || isSubmitting}
        busy={isSubmitting}
        testID="kc-totp-submit"
      />
    </ChallengeFrame>
  );
}

/**
 * `otp` (spec/03 §4.6): the masked destination, a resend button with the server's cooldown, and a
 * "Send me a code" button first when the server has not sent one yet (`sent: false`).
 */
export function OtpScreen(presentation: ChallengePresentationProps<'otp'>) {
  const { challenge, isSubmitting, strings, submit } = presentation;
  const { sent, digits, channel, destinationMasked, resendAllowedAt } =
    challenge.params;
  const now = useNow(resendAllowedAt !== undefined);
  const wait = secondsUntil(resendAllowedAt, now);
  const sms = channel === 'sms';
  const destination =
    destinationMasked ?? (sms ? strings.yourPhone : strings.yourEmail);
  const [code, setCode] = useState('');
  const send = () => {
    if (code.length > 0 && !isSubmitting) submit({ kind: 'otp', code });
  };
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={sms ? strings.textMessageCode : strings.emailCode}
      subtitle={
        sent
          ? strings.weSentCode(digits, destination)
          : strings.weCanSendCode(digits, destination)
      }
    >
      {sent ? (
        <>
          <Field
            label={strings.code}
            value={code}
            onChangeText={(t) => setCode(digitsOnly(t, digits))}
            keyboardType="number-pad"
            autoComplete={sms ? 'sms-otp' : 'one-time-code'}
            textContentType="oneTimeCode"
            maxLength={digits}
            onSubmitEditing={send}
            editable={!isSubmitting}
            autoFocus
            style={[styles.input, styles.code]}
            testID="kc-otp"
          />
          <PrimaryButton
            title={strings.verify}
            onPress={send}
            disabled={code.length === 0 || isSubmitting}
            busy={isSubmitting}
            testID="kc-otp-submit"
          />
          <SecondaryButton
            title={wait > 0 ? strings.resendCodeIn(wait) : strings.resendCode}
            onPress={() => submit({ kind: 'otpResend' })}
            disabled={wait > 0 || isSubmitting}
            testID="kc-otp-resend"
          />
        </>
      ) : (
        <PrimaryButton
          title={wait > 0 ? strings.sendMeCodeIn(wait) : strings.sendMeCode}
          onPress={() => submit({ kind: 'otpResend' })}
          disabled={wait > 0 || isSubmitting}
          busy={isSubmitting}
          testID="kc-otp-send"
        />
      )}
    </ChallengeFrame>
  );
}

export function PasskeyScreen(
  presentation: ChallengePresentationProps<'passkey'>
) {
  const { challenge, isSubmitting, strings } = presentation;
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.passkeyTitle}
      subtitle={
        challenge.params?.discoverable === true
          ? strings.passkeyDiscoverable
          : strings.passkeyAllowList
      }
    >
      <PrimaryButton
        title={strings.continueWithPasskey}
        onPress={() => presentation.usePasskey()}
        disabled={isSubmitting || challenge.params === undefined}
        busy={isSubmitting}
        testID="kc-use-passkey"
      />
    </ChallengeFrame>
  );
}

export function PasskeyRegistrationScreen(
  presentation: ChallengePresentationProps<'passkey_registration'>
) {
  const { challenge, isSubmitting, strings, submit } = presentation;
  const params = challenge.params;
  const [label, setLabel] = useState('');
  const user = params?.user.name ?? strings.yourAccount;
  // spec/03 §4.11: a skippable registration is an offer ("Not now"), not a requirement.
  const subtitle = challenge.skippable
    ? strings.passkeyOffer(user)
    : strings.passkeyRequired(params?.rp.name ?? strings.thisService, user);
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.createAPasskey}
      subtitle={subtitle}
    >
      <Field
        label={strings.passkeyName}
        value={label}
        onChangeText={setLabel}
        editable={!isSubmitting}
        testID="kc-passkey-label"
      />
      <PrimaryButton
        title={strings.createPasskey}
        onPress={() =>
          presentation.registerPasskey(
            label.trim().length > 0 ? label.trim() : undefined
          )
        }
        disabled={isSubmitting || params === undefined}
        busy={isSubmitting}
        testID="kc-create-passkey"
      />
      {challenge.skippable && (
        <SecondaryButton
          title={strings.notNow}
          onPress={() => submit({ kind: 'skip' })}
          disabled={isSubmitting}
          testID="kc-skip"
        />
      )}
    </ChallengeFrame>
  );
}

/**
 * `push_enrollment` (spec/03 §4.15): enrolls this device with the DPoP key. Messages reach it through
 * the screen's `pushRegistration`; without one the device reads its approvals itself (`none`).
 */
export function PushEnrollmentScreen(
  presentation: ChallengePresentationProps<'push_enrollment'>
) {
  const { flowContext, isSubmitting, strings } = presentation;
  const [label, setLabel] = useState('');
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.pushEnrollTitle}
      subtitle={strings.pushEnrollSubtitle(
        flowContext.clientName ?? strings.thisService
      )}
    >
      <Field
        label={strings.deviceName}
        value={label}
        onChangeText={setLabel}
        editable={!isSubmitting}
        testID="kc-push-device-label"
      />
      <PrimaryButton
        title={strings.pushEnroll}
        onPress={() =>
          presentation.enrollPush(
            label.trim().length > 0 ? label.trim() : strings.thisDevice
          )
        }
        disabled={isSubmitting}
        busy={isSubmitting}
        testID="kc-push-enroll"
      />
    </ChallengeFrame>
  );
}

/** `recovery_code` (spec/03 §4.8): one single-use code, with the remaining count and a warning. */
export function RecoveryCodeScreen(
  presentation: ChallengePresentationProps<'recovery_code'>
) {
  const { challenge, isSubmitting, strings, submit } = presentation;
  const { remaining, shouldWarn } = challenge.params;
  const [code, setCode] = useState('');
  const send = () => {
    if (code.trim().length > 0 && !isSubmitting)
      submit({ kind: 'recoveryCode', code: code.trim() });
  };
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.recoveryCode}
      subtitle={
        remaining !== undefined
          ? strings.recoveryCodeLeft(remaining)
          : strings.recoveryCodeEnter
      }
    >
      {shouldWarn && (
        <Text style={styles.warning} testID="kc-recovery-low">
          {strings.recoveryCodeLow}
        </Text>
      )}
      <Field
        label={strings.recoveryCode}
        placeholder="XXXX-XXXX-XXXX"
        value={code}
        onChangeText={setCode}
        autoCapitalize="characters"
        onSubmitEditing={send}
        editable={!isSubmitting}
        autoFocus
        testID="kc-recovery-code"
      />
      <PrimaryButton
        title={strings.signIn}
        onPress={send}
        disabled={code.trim().length === 0 || isSubmitting}
        busy={isSubmitting}
        testID="kc-recovery-code-submit"
      />
    </ChallengeFrame>
  );
}

/** `update_password` (spec/03 §4.12): the new password twice, with the realm's policy as hints. */
export function UpdatePasswordScreen(
  presentation: ChallengePresentationProps<'update_password'>
) {
  const { challenge, flowContext, isSubmitting, strings, submit } =
    presentation;
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  // "Sign out of other devices" (spec/21 D5): shown only when offered, seeded with the server's default.
  const suggestedLogout = challenge.params.logoutOtherSessions;
  const [logoutOtherSessions, setLogoutOtherSessions] = useState(
    suggestedLogout ?? false
  );
  // A skippable password change is one the app asked for (spec/21): the user chose it and may cancel.
  const requested = challenge.skippable;
  const canSubmit =
    password.length > 0 && confirm === password && !isSubmitting;
  const send = () => {
    if (canSubmit)
      submit({
        kind: 'updatePassword',
        password,
        confirm,
        ...(suggestedLogout !== undefined && { logoutOtherSessions }),
      });
  };
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.chooseNewPassword}
      subtitle={
        requested ? strings.passwordEnterNew : strings.passwordMustUpdate
      }
    >
      <AutofillUsernameField
        username={flowContext.username ?? challenge.params.username}
        strings={strings}
      />
      <Field
        label={strings.newPassword}
        value={password}
        onChangeText={setPassword}
        secureTextEntry
        autoComplete="new-password"
        textContentType="newPassword"
        editable={!isSubmitting}
        testID="kc-new-password"
      />
      <Field
        label={strings.confirmNewPassword}
        value={confirm}
        onChangeText={setConfirm}
        secureTextEntry
        autoComplete="new-password"
        textContentType="newPassword"
        onSubmitEditing={send}
        editable={!isSubmitting}
        testID="kc-new-password-confirm"
      />
      {challenge.params.hints.length > 0 && (
        <View>
          {challenge.params.hints.map((hint) => (
            <Text key={hint} style={styles.caption}>
              {`• ${hint}`}
            </Text>
          ))}
        </View>
      )}
      {confirm.length > 0 && confirm !== password && (
        <Text style={styles.error}>{strings.passwordsDoNotMatch}</Text>
      )}
      {suggestedLogout !== undefined && (
        <View style={styles.row}>
          <Text style={[styles.body, styles.grow]}>
            {strings.logoutOtherSessions}
          </Text>
          <Switch
            value={logoutOtherSessions}
            onValueChange={setLogoutOtherSessions}
            disabled={isSubmitting}
            accessibilityLabel={strings.logoutOtherSessions}
            testID="kc-logout-other-sessions"
          />
        </View>
      )}
      <PrimaryButton
        title={strings.updatePassword}
        onPress={send}
        disabled={!canSubmit}
        busy={isSubmitting}
        testID="kc-update-password"
      />
      {requested && (
        <SecondaryButton
          title={strings.cancel}
          onPress={() => submit({ kind: 'skip' })}
          disabled={isSubmitting}
          testID="kc-skip"
        />
      )}
    </ChallengeFrame>
  );
}

/** `verify_email` (spec/03 §4.13): the code sent to the masked address, with resend and cooldown. */
export function VerifyEmailScreen(
  presentation: ChallengePresentationProps<'verify_email'>
) {
  const { challenge, isSubmitting, strings, submit } = presentation;
  const { sent, digits, emailMasked, resendAllowedAt } = challenge.params;
  const now = useNow(resendAllowedAt !== undefined);
  const wait = secondsUntil(resendAllowedAt, now);
  const destination = emailMasked ?? strings.yourEmail;
  const [code, setCode] = useState('');
  const send = () => {
    if (code.length > 0 && !isSubmitting) submit({ kind: 'verifyEmail', code });
  };
  const resendTitle = sent
    ? wait > 0
      ? strings.resendCodeIn(wait)
      : strings.resendCode
    : wait > 0
      ? strings.sendCodeIn(wait)
      : strings.sendCode;
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.verifyEmail}
      subtitle={
        sent
          ? strings.weSentCode(digits, destination)
          : strings.weNeedToSendCode(digits, destination)
      }
    >
      {sent && (
        <>
          <Field
            label={strings.code}
            value={code}
            onChangeText={(t) => setCode(digitsOnly(t, digits))}
            keyboardType="number-pad"
            autoComplete="one-time-code"
            textContentType="oneTimeCode"
            maxLength={digits}
            onSubmitEditing={send}
            editable={!isSubmitting}
            autoFocus
            style={[styles.input, styles.code]}
            testID="kc-verify-email-code"
          />
          <PrimaryButton
            title={strings.verify}
            onPress={send}
            disabled={code.length === 0 || isSubmitting}
            busy={isSubmitting}
            testID="kc-verify-email-submit"
          />
        </>
      )}
      <SecondaryButton
        title={resendTitle}
        onPress={() => submit({ kind: 'verifyEmailResend' })}
        disabled={wait > 0 || isSubmitting}
        testID="kc-verify-email-resend"
      />
      {challenge.skippable && (
        <SecondaryButton
          title={strings.notNow}
          onPress={() => submit({ kind: 'skip' })}
          disabled={isSubmitting}
          testID="kc-skip"
        />
      )}
    </ChallengeFrame>
  );
}

/** `terms` (spec/03 §4.14): the text and/or a link, then accept or decline (decline ends the login). */
export function TermsScreen(presentation: ChallengePresentationProps<'terms'>) {
  const { challenge, isSubmitting, strings, submit } = presentation;
  const { text, url, version } = challenge.params;
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.terms}
      subtitle={
        version !== undefined ? strings.termsVersion(version) : undefined
      }
    >
      {text !== undefined && (
        <ScrollView style={styles.termsText} nestedScrollEnabled>
          <Text style={styles.caption} testID="kc-terms-text">
            {text}
          </Text>
        </ScrollView>
      )}
      {url !== undefined && (
        <SecondaryButton
          title={strings.readFullTerms}
          onPress={() => {
            Linking.openURL(url).catch(() => {});
          }}
          testID="kc-terms-link"
        />
      )}
      <PrimaryButton
        title={strings.accept}
        onPress={() => submit({ kind: 'terms', accepted: true })}
        disabled={isSubmitting}
        busy={isSubmitting}
        testID="kc-terms-accept"
      />
      <SecondaryButton
        title={strings.decline}
        onPress={() => submit({ kind: 'terms', accepted: false })}
        disabled={isSubmitting}
        destructive
        testID="kc-terms-decline"
      />
    </ChallengeFrame>
  );
}

/**
 * `push` (spec/03 §4.7): sends the request when the user asks (or shows the one already sent), shows
 * the number for number match, and polls every `poll_interval` seconds until the device answers.
 */
export function PushScreen(presentation: ChallengePresentationProps<'push'>) {
  const { challenge, isSubmitting, strings, submit } = presentation;
  const params = challenge.params;
  const now = useNow(params.resendAllowedAt !== undefined);
  const wait = secondsUntil(params.resendAllowedAt, now);
  const device = params.devices[0] ?? strings.yourPhone;
  // Poll while the challenge is pending; the server advances on `approved` (spec/03 §4.7).
  const latest = useRef(presentation);
  latest.current = presentation;
  useEffect(() => {
    if (!params.isPending) return undefined;
    const timer = setInterval(() => {
      if (!latest.current.isSubmitting)
        latest.current.submit({ kind: 'pushPoll' });
    }, params.pollInterval * 1000);
    return () => clearInterval(timer);
  }, [params.cid, params.isPending, params.pollInterval]);
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.approveOnPhone}
      subtitle={
        params.sent ? strings.pushSent(device) : strings.pushCanSend(device)
      }
    >
      {params.sent ? (
        <>
          {params.userVerificationNumber !== undefined && (
            <View style={styles.centered}>
              <Text style={styles.caption}>{strings.pushChooseNumber}</Text>
              <Text style={styles.bigNumber} testID="kc-push-number">
                {params.userVerificationNumber}
              </Text>
            </View>
          )}
          <View style={styles.row}>
            <ActivityIndicator size="small" />
            <Text style={styles.caption} testID="kc-push-waiting">
              {strings.pushWaiting}
            </Text>
          </View>
          <SecondaryButton
            title={strings.checkNow}
            onPress={() => submit({ kind: 'pushPoll' })}
            disabled={isSubmitting}
            testID="kc-push-poll"
          />
        </>
      ) : (
        <PrimaryButton
          title={wait > 0 ? strings.sendRequestIn(wait) : strings.sendRequest}
          onPress={() => submit({ kind: 'pushResend' })}
          disabled={wait > 0 || isSubmitting}
          busy={isSubmitting}
          testID="kc-push-send"
        />
      )}
    </ChallengeFrame>
  );
}

/** The localized text for a `pin` / `pin_setup` error code, else `undefined` (the server's message is shown). */
function pinErrorText(
  code: string | undefined,
  length: number,
  strings: NativeLoginStrings
): string | undefined {
  switch (code) {
    case ChallengeErrorCode.invalidCredential:
      return strings.pinIncorrect;
    case ChallengeErrorCode.missingCredential:
      return strings.pinEnter;
    case ChallengeErrorCode.pinMismatch:
      return strings.pinMismatch;
    case ChallengeErrorCode.weakPin:
      return strings.pinWeak;
    case ChallengeErrorCode.invalidFormat:
      return strings.pinInvalidFormat(length);
    default:
      return undefined;
  }
}

/**
 * `pin` (spec/03 §4.17): one slot per digit, a numeric keypad, masked entry; submits when every slot
 * is filled. A `credential_locked` descriptor replaces the keypad with an explanation: the PIN must be
 * reset (on the web or by an administrator), so only cancel (or another way) is left.
 */
export function PinScreen(presentation: ChallengePresentationProps<'pin'>) {
  const { challenge, isSubmitting, strings, submit } = presentation;
  const { length } = challenge.params;
  const [pin, setPin] = useState('');
  if (isChallengeLocked(challenge)) {
    return (
      <ChallengeFrame
        presentation={presentation as ChallengePresentationProps}
        title={strings.pinLockedTitle}
        errorText={strings.pinTooMany}
      >
        <Text style={styles.body} testID="kc-pin-locked">
          {strings.pinLocked}
        </Text>
      </ChallengeFrame>
    );
  }
  const digit = (d: string) => {
    if (pin.length >= length) return;
    const next = pin + d;
    if (next.length === length) {
      setPin('');
      submit({ kind: 'pin', pin: next });
    } else {
      setPin(next);
    }
  };
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.pinTitle}
      subtitle={strings.pinSubtitle(length)}
      errorText={pinErrorText(challenge.error?.code, length, strings)}
    >
      <PinSlots length={length} filled={pin.length} strings={strings} />
      <PinKeypad
        enabled={!isSubmitting}
        strings={strings}
        onDigit={digit}
        onDelete={() => setPin((p) => p.slice(0, -1))}
      />
    </ChallengeFrame>
  );
}

/**
 * `pin_setup` (spec/03 §4.18): the new PIN, then the same PIN again; a local mismatch starts over
 * without a round trip. The server's `pin_mismatch`, `invalid_format` and `weak_pin` are shown above
 * the slots.
 */
export function PinSetupScreen(
  presentation: ChallengePresentationProps<'pin_setup'>
) {
  const { challenge, isSubmitting, strings, submit } = presentation;
  const { length } = challenge.params;
  const [pin, setPin] = useState('');
  const [confirm, setConfirm] = useState('');
  const [confirming, setConfirming] = useState(false);
  const [localMismatch, setLocalMismatch] = useState(false);
  const digit = (d: string) => {
    if (confirming) {
      if (confirm.length >= length) return;
      const second = confirm + d;
      if (second.length < length) {
        setConfirm(second);
        return;
      }
      setPin('');
      setConfirm('');
      setConfirming(false);
      if (second === pin) submit({ kind: 'pinSetup', pin, confirm: second });
      else setLocalMismatch(true);
    } else if (pin.length < length) {
      const first = pin + d;
      setPin(first);
      if (first.length === length) {
        setLocalMismatch(false);
        setConfirming(true);
      }
    }
  };
  const remove = () => {
    if (confirming && confirm.length === 0) {
      setConfirming(false);
      setPin('');
    } else if (confirming) {
      setConfirm((c) => c.slice(0, -1));
    } else {
      setPin((p) => p.slice(0, -1));
    }
  };
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={confirming ? strings.pinConfirmTitle : strings.pinChooseTitle}
      subtitle={
        confirming
          ? strings.pinConfirmSubtitle(length)
          : strings.pinChooseSubtitle(length)
      }
      errorText={pinErrorText(challenge.error?.code, length, strings)}
    >
      {localMismatch && (
        <Text
          style={styles.error}
          accessibilityRole="alert"
          testID="kc-pin-mismatch"
        >
          {strings.pinMismatch}
        </Text>
      )}
      <PinSlots
        length={length}
        filled={confirming ? confirm.length : pin.length}
        strings={strings}
      />
      <PinKeypad
        enabled={!isSubmitting}
        strings={strings}
        onDigit={digit}
        onDelete={remove}
      />
      {challenge.skippable && (
        <SecondaryButton
          title={strings.notNow}
          onPress={() => submit({ kind: 'skip' })}
          disabled={isSubmitting}
          testID="kc-skip"
        />
      )}
    </ChallengeFrame>
  );
}

/** One slot per digit; filled slots show a dot, never the digit. */
export function PinSlots({
  length,
  filled,
  strings,
}: {
  length: number;
  filled: number;
  strings: NativeLoginStrings;
}) {
  return (
    <View
      style={styles.pinSlots}
      accessible
      accessibilityLabel={strings.pinDigitsEntered(filled, length)}
      testID="kc-pin-slots"
    >
      {Array.from({ length }, (_, index) => (
        <View
          key={index}
          style={[styles.pinSlot, index < filled && styles.pinSlotFilled]}
        />
      ))}
    </View>
  );
}

const PIN_KEYS = [
  ['1', '2', '3'],
  ['4', '5', '6'],
  ['7', '8', '9'],
  [undefined, '0', 'delete'],
] as const;

/** A 3×4 numeric keypad (1–9, 0, delete): never the system keyboard, so no autofill or suggestions. */
export function PinKeypad({
  enabled,
  strings,
  onDigit,
  onDelete,
}: {
  enabled: boolean;
  strings: NativeLoginStrings;
  onDigit(digit: string): void;
  onDelete(): void;
}) {
  return (
    <View style={styles.pinKeypad}>
      {PIN_KEYS.map((row, r) => (
        <View key={r} style={styles.pinRow}>
          {row.map((key, k) =>
            key === undefined ? (
              <View key={k} style={styles.pinKeySpacer} />
            ) : (
              <Pressable
                key={k}
                accessibilityRole="button"
                accessibilityLabel={key === 'delete' ? strings.delete : key}
                accessibilityState={{ disabled: !enabled }}
                disabled={!enabled}
                onPress={() => (key === 'delete' ? onDelete() : onDigit(key))}
                style={({ pressed }) => [
                  styles.pinKey,
                  !enabled && styles.buttonDisabled,
                  pressed && styles.buttonPressed,
                ]}
                testID={
                  key === 'delete' ? 'kc-pin-delete' : `kc-pin-key-${key}`
                }
              >
                <Text style={styles.pinKeyText}>
                  {key === 'delete' ? '⌫' : key}
                </Text>
              </Pressable>
            )
          )}
        </View>
      ))}
    </View>
  );
}

/**
 * `organization_select` (spec/03 §4.20): the user's organizations (display name, falling back to the
 * name), the active one preselected, and Continue to answer. The server's `invalid_organization` and
 * `missing_credential` are shown above the list.
 */
export function OrganizationSelectScreen(
  presentation: ChallengePresentationProps<'organization_select'>
) {
  const { challenge, isSubmitting, strings, submit } = presentation;
  const { organizations, activeId } = challenge.params;
  const [selection, setSelection] = useState<string | undefined>();
  const selected = selection ?? activeId;
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.organizationTitle}
      subtitle={strings.organizationSubtitle}
      errorText={organizationErrorText(challenge.error?.code, strings)}
    >
      <View
        style={styles.organizations}
        accessibilityRole="radiogroup"
        accessibilityLabel={strings.organizationTitle}
      >
        {organizations.map((o) => (
          <Pressable
            key={o.id}
            accessibilityRole="radio"
            accessibilityState={{
              selected: o.id === selected,
              disabled: isSubmitting,
            }}
            disabled={isSubmitting}
            onPress={() => setSelection(o.id)}
            style={[
              styles.organization,
              o.id === selected && styles.chipSelected,
            ]}
            testID={`kc-organization-${o.id}`}
          >
            <Text style={styles.body}>{organizationLabel(o)}</Text>
          </Pressable>
        ))}
      </View>
      <PrimaryButton
        title={strings.continue}
        onPress={() => {
          if (selected !== undefined)
            submit({ kind: 'organizationSelect', organizationId: selected });
        }}
        disabled={selected === undefined || isSubmitting}
        busy={isSubmitting}
        testID="kc-organization-submit"
      />
    </ChallengeFrame>
  );
}

/** The localized text for an `organization_select` error code, else `undefined` (the server's message is shown). */
function organizationErrorText(
  code: string | undefined,
  strings: NativeLoginStrings
): string | undefined {
  switch (code) {
    case ChallengeErrorCode.invalidOrganization:
      return strings.organizationNotMember;
    case ChallengeErrorCode.missingCredential:
      return strings.organizationChoose;
    default:
      return undefined;
  }
}

/**
 * `magic_link` (spec/03 §4.21): sends the link when the user asks (or shows the one already sent),
 * then waits while it polls every `poll_interval` seconds, one poll per round trip; opening the link on
 * any device signs the user in here. "Send another link" follows the server's `resend_allowed_at`;
 * `expired` and `resend_too_soon` are shown localized.
 */
export function MagicLinkScreen(
  presentation: ChallengePresentationProps<'magic_link'>
) {
  const { challenge, isSubmitting, strings, submit } = presentation;
  const params = challenge.params;
  const now = useNow(params.resendAllowedAt !== undefined);
  const wait = secondsUntil(params.resendAllowedAt, now);
  const destination = params.emailMasked ?? strings.yourEmail;
  // One poll per round trip while the link is pending: each wait starts from the latest challenge and
  // interval. The server advances once the link was opened and answers `expired` (sent: false) after
  // expires_at, which ends the polling.
  const latest = useRef(presentation);
  latest.current = presentation;
  useEffect(() => {
    if (isSubmitting || !params.isPending) return undefined;
    const timer = setTimeout(() => {
      if (!latest.current.isSubmitting)
        latest.current.submit({ kind: 'magicLinkPoll' });
    }, params.pollInterval * 1000);
    return () => clearTimeout(timer);
  }, [challenge, isSubmitting, params.isPending, params.pollInterval]);
  const sendTitle =
    wait > 0
      ? strings.sendAnotherLinkIn(wait)
      : params.isPending
        ? strings.sendAnotherLink
        : strings.sendLink;
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.magicLinkTitle}
      subtitle={
        params.isPending
          ? strings.magicLinkSent(destination)
          : strings.magicLinkCanSend(destination)
      }
      errorText={magicLinkErrorText(challenge.error?.code, strings)}
    >
      {params.isPending ? (
        <>
          <View style={styles.row}>
            <ActivityIndicator size="small" />
            <Text style={styles.caption} testID="kc-magic-link-waiting">
              {strings.magicLinkWaiting}
            </Text>
          </View>
          <SecondaryButton
            title={strings.checkNow}
            onPress={() => submit({ kind: 'magicLinkPoll' })}
            disabled={isSubmitting}
            testID="kc-magic-link-poll"
          />
          <SecondaryButton
            title={sendTitle}
            onPress={() => submit({ kind: 'magicLinkSend' })}
            disabled={wait > 0 || isSubmitting}
            testID="kc-magic-link-send"
          />
        </>
      ) : (
        <PrimaryButton
          title={sendTitle}
          onPress={() => submit({ kind: 'magicLinkSend' })}
          disabled={wait > 0 || isSubmitting}
          busy={isSubmitting}
          testID="kc-magic-link-send"
        />
      )}
    </ChallengeFrame>
  );
}

/** The localized text for a `magic_link` error code, else `undefined` (the server's message is shown). */
function magicLinkErrorText(
  code: string | undefined,
  strings: NativeLoginStrings
): string | undefined {
  switch (code) {
    case ChallengeErrorCode.expired:
      return strings.magicLinkExpired;
    case ChallengeErrorCode.resendTooSoon:
      return strings.magicLinkTooSoon;
    default:
      return undefined;
  }
}

/**
 * `captcha` (spec/03 §4.22): solves the ALTCHA puzzle in native code on mount and submits it, usually
 * within a fraction of a second; meanwhile it shows "Verifying you're not a bot…". A refused answer
 * (`invalid_captcha`, `expired`, `missing_credential`) comes back as a new set with a fresh puzzle,
 * which mounts this screen again and is solved again; when this device cannot solve it
 * (`captcha_failed`) "Try again" restarts it. Unmounting stops the native search. `slow_down`,
 * `access_denied` (the per-login cap) and `server_error` end the flow.
 */
export function CaptchaScreen(
  presentation: ChallengePresentationProps<'captcha'>
) {
  const { challenge, strings, isVerifying, isSubmitting } = presentation;
  const latest = useRef(presentation);
  latest.current = presentation;
  const solving = useRef<AbortController | undefined>(undefined);
  const solve = () => {
    solving.current?.abort();
    const controller = new AbortController();
    solving.current = controller;
    latest.current.solveCaptcha(controller.signal);
  };
  // Once per puzzle: every new set (also the fresh puzzle after a refusal) mounts a new screen.
  useEffect(() => {
    solve();
    return () => solving.current?.abort();
  }, [challenge.id]);
  const busy = isVerifying || isSubmitting;
  return (
    <ChallengeFrame
      presentation={presentation as ChallengePresentationProps}
      title={strings.captchaTitle}
      errorText={captchaErrorText(challenge.error?.code, strings)}
    >
      {busy ? (
        <View style={styles.row}>
          <ActivityIndicator />
          <Text style={styles.caption} testID="kc-captcha-verifying">
            {strings.captchaVerifying}
          </Text>
        </View>
      ) : (
        <PrimaryButton
          title={strings.tryAgain}
          onPress={solve}
          testID="kc-captcha-retry"
        />
      )}
    </ChallengeFrame>
  );
}

/** The localized text for a `captcha` error code, else `undefined` (the server's message is shown). */
function captchaErrorText(
  code: string | undefined,
  strings: NativeLoginStrings
): string | undefined {
  switch (code) {
    case ChallengeErrorCode.invalidCaptcha:
    case ChallengeErrorCode.missingCredential:
      return strings.captchaFailedRetrying;
    case ChallengeErrorCode.expired:
      return strings.captchaExpiredRetrying;
    default:
      return undefined;
  }
}

/** Shown for `select` and unknown types: offer the alternatives or the web. */
export function UnsupportedScreen(presentation: ChallengePresentationProps) {
  const { strings, challenge } = presentation;
  return (
    <ChallengeFrame
      presentation={presentation}
      title={strings.updateRequired}
      subtitle={strings.unsupported(challenge.wireType)}
    />
  );
}

/** The chooser's label for a challenge, as in the native UI layers. */
export function chooserTitle(
  challenge: Challenge,
  strings: NativeLoginStrings
): string {
  switch (challenge.type) {
    case 'passkey':
      return strings.usePasskey;
    case 'password':
      return strings.usePassword;
    case 'totp':
      return strings.useAuthenticator;
    case 'otp':
      return challenge.params.channel === 'sms'
        ? strings.textMeCode
        : strings.emailMeCode;
    case 'recovery_code':
      return strings.useRecoveryCode;
    case 'push':
      return strings.approveOnPhone;
    case 'pin':
      return strings.usePin;
    case 'magic_link':
      return strings.emailMeLink;
    default:
      return challenge.label ?? challenge.wireType;
  }
}

export function DefaultChallengeChooser({
  alternatives,
  strings,
  select,
}: ChallengeChooserProps) {
  const choices = alternatives.filter((c) => c.supported);
  if (choices.length === 0) return null;
  return (
    <View style={styles.chooser}>
      <Text style={styles.caption}>{strings.tryAnotherWay}</Text>
      {choices.map((c) => (
        <SecondaryButton
          key={c.id}
          title={chooserTitle(c, strings)}
          onPress={() => select(c)}
          testID={`kc-switch-to-${c.wireType}`}
        />
      ))}
    </View>
  );
}

/** `redirect_to_web` (spec/03 §3.4): explains and opens the browser. */
export function RedirectToWebScreen({
  request,
  isSubmitting,
  message,
  strings,
  open,
  cancel,
}: {
  request: RedirectToWebRequest;
  isSubmitting: boolean;
  message?: string;
  strings: NativeLoginStrings;
  open(): void;
  cancel(): void;
}) {
  const reason = request.reason;
  const explanation =
    reason !== undefined && reason.startsWith('required_action:')
      ? strings.accountNeedsAttention(
          reason
            .slice('required_action:'.length)
            .replace(/_/g, ' ')
            .toLowerCase()
        )
      : (request.errorDescription ?? strings.completeOnWeb);
  return (
    <View style={styles.screen}>
      <Text style={styles.title} accessibilityRole="header">
        {strings.continueInBrowser}
      </Text>
      <Text style={styles.caption}>{explanation}</Text>
      {message !== undefined && <Text style={styles.error}>{message}</Text>}
      <PrimaryButton
        title={strings.openBrowser}
        onPress={open}
        disabled={isSubmitting}
        busy={isSubmitting}
        testID="kc-open-browser"
      />
      <SecondaryButton
        title={strings.cancel}
        onPress={cancel}
        disabled={isSubmitting}
        testID="kc-cancel"
      />
    </View>
  );
}

export const styles = StyleSheet.create({
  screen: { gap: 12 },
  field: { gap: 4 },
  title: { fontSize: 22, fontWeight: '700' },
  label: { fontSize: 15, fontWeight: '500' },
  body: { fontSize: 15 },
  grow: { flex: 1 },
  caption: { fontSize: 13, color: '#6b7280' },
  error: { fontSize: 13, color: '#b91c1c' },
  warning: { fontSize: 13, color: '#b45309' },
  input: {
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: '#9ca3af',
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 16,
  },
  readOnly: { color: '#6b7280', backgroundColor: '#f3f4f6' },
  code: { letterSpacing: 6, fontSize: 22, textAlign: 'center' },
  button: {
    backgroundColor: '#2563eb',
    borderRadius: 8,
    paddingVertical: 12,
    alignItems: 'center',
  },
  buttonDestructive: { backgroundColor: '#b91c1c' },
  buttonDisabled: { opacity: 0.5 },
  buttonPressed: { opacity: 0.8 },
  buttonText: { color: '#ffffff', fontSize: 16, fontWeight: '600' },
  secondaryButton: { paddingVertical: 10, alignItems: 'center' },
  secondaryButtonText: { color: '#2563eb', fontSize: 15 },
  destructiveText: { color: '#b91c1c' },
  chooser: { gap: 4, marginTop: 8 },
  picker: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  chip: {
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: '#9ca3af',
    borderRadius: 16,
    paddingHorizontal: 12,
    paddingVertical: 6,
  },
  chipSelected: { borderColor: '#2563eb', backgroundColor: '#dbeafe' },
  organizations: { gap: 8 },
  organization: {
    borderWidth: 1,
    borderColor: '#d1d5db',
    borderRadius: 8,
    paddingHorizontal: 14,
    paddingVertical: 12,
  },
  centered: { alignItems: 'center', gap: 4 },
  bigNumber: { fontSize: 44, fontWeight: '700' },
  row: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  termsText: { maxHeight: 220 },
  pinSlots: {
    flexDirection: 'row',
    justifyContent: 'center',
    gap: 12,
    paddingVertical: 8,
  },
  pinSlot: {
    width: 16,
    height: 16,
    borderRadius: 8,
    borderWidth: 1.5,
    borderColor: '#6b7280',
  },
  pinSlotFilled: { backgroundColor: '#111827', borderColor: '#111827' },
  pinKeypad: { alignItems: 'center', gap: 8 },
  pinRow: { flexDirection: 'row', gap: 12 },
  pinKey: {
    width: 72,
    height: 52,
    borderRadius: 8,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: '#9ca3af',
    alignItems: 'center',
    justifyContent: 'center',
  },
  pinKeySpacer: { width: 72, height: 52 },
  pinKeyText: { fontSize: 22, fontWeight: '500' },
});
