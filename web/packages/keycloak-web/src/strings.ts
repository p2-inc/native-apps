/**
 * The default UI strings of the React components and the web components, in English. Replace some or
 * all through the components' `strings` prop / property, or pass a whole catalogue for another
 * language. Server-sent labels and error messages (already localized through `ui_locales`) win over
 * these where the server sends them.
 */
export interface LoginStrings {
  signIn: string;
  contactingServer: string;
  cancel: string;
  continue: string;
  verify: string;
  tryAnotherWay: string;
  signingInAs(name: string): string;
  username: string;
  usernameOrEmail: string;
  password: string;
  enterPassword: string;
  authenticatorCode: string;
  enterTotp(digits: number): string;
  code: string;
  emailCode: string;
  textMessageCode: string;
  weSentCode(digits: number, destination: string): string;
  weCanSendCode(digits: number, destination: string): string;
  sendCode: string;
  resendCode: string;
  resendCodeIn(seconds: number): string;
  passkeyTitle: string;
  continueWithPasskey: string;
  passkeyAutofillHint: string;
  createAPasskey: string;
  createPasskey: string;
  passkeyName: string;
  notNow: string;
  recoveryCode: string;
  recoveryCodeLeft(remaining: number): string;
  chooseNewPassword: string;
  newPassword: string;
  confirmNewPassword: string;
  passwordsDoNotMatch: string;
  logoutOtherSessions: string;
  updatePassword: string;
  verifyEmail: string;
  weSentEmailCode(digits: number, destination: string): string;
  terms: string;
  readFullTerms: string;
  accept: string;
  decline: string;
  approveOnPhone: string;
  pushSent(device: string): string;
  pushCanSend(device: string): string;
  pushChooseNumber(number: string): string;
  pushWaiting: string;
  sendRequest: string;
  pinTitle: string;
  pinSubtitle(length: number): string;
  pinChooseTitle: string;
  pinChooseSubtitle(length: number): string;
  pinConfirm: string;
  /** `organization_select` (spec/03 §4.20). */
  chooseOrganization: string;
  chooseOrganizationSubtitle: string;
  /** `magic_link` (spec/03 §4.21). */
  magicLinkCanSend(destination: string): string;
  magicLinkSent(destination: string): string;
  magicLinkWaiting: string;
  sendLink: string;
  sendAnotherLink: string;
  sendAnotherLinkIn(seconds: number): string;
  /** `captcha` (spec/03 §4.22): shown while the puzzle is solved, usually for a moment. */
  captchaVerifying: string;
  continueInBrowser: string;
  completeInPopup: string;
  openWindow: string;
  attemptsLeft(remaining: number): string;
  unsupported(wireType: string): string;
  /** "Try another way" entries, by challenge type. */
  alternative(type: string): string;
  createAccount: string;
  forgotPassword: string;
  backToSignIn: string;
  signUpTitle: string;
  resetPasswordTitle: string;
  confirmPassword: string;
  yourEmail: string;
  yourPhone: string;
  errors: Partial<Record<string, string>>;

  // Account widgets (spec/22 phase 4).
  loading: string;
  retry: string;
  save: string;
  saved: string;
  edit: string;
  profileTitle: string;
  credentialsTitle: string;
  sessionsTitle: string;
  organizationsTitle: string;
  rename: string;
  remove: string;
  add: string;
  change: string;
  credentialLabel: string;
  /** "Added on …" under a credential. */
  addedOn(date: string): string;
  removeConfirm(name: string): string;
  /** Shown before a sensitive change when the last sign-in is older than the widget allows. */
  confirmItsYou: string;
  thisDevice: string;
  lastActive(date: string): string;
  signOutSession: string;
  signOutOtherSessions: string;
  noOrganization: string;
  activeOrganization: string;
  /**
   * Keycloak's message keys that its account API and user profile send instead of text: `${email}`
   * labels, `otp-display-name`, `error-invalid-email`. `{0}`, `{1}`… are the message's parameters.
   * Unknown keys fall back to a readable form of the key (`phoneNumber` → "Phone number").
   */
  messages: Partial<Record<string, string>>;
}

const alternatives: Record<string, string> = {
  passkey: 'Use a passkey',
  password: 'Use your password',
  totp: 'Use your authenticator app',
  otp: 'Get a code',
  push: 'Approve on your phone',
  recovery_code: 'Use a recovery code',
  pin: 'Use your PIN',
  magic_link: 'Email me a sign-in link',
  username: 'Enter your username',
};

export const defaultLoginStrings: LoginStrings = {
  signIn: 'Sign in',
  contactingServer: 'Contacting the server…',
  cancel: 'Cancel',
  continue: 'Continue',
  verify: 'Verify',
  tryAnotherWay: 'Try another way',
  signingInAs: (name) => `Signing in as ${name}`,
  username: 'Username',
  usernameOrEmail: 'Username or email',
  password: 'Password',
  enterPassword: 'Enter your password',
  authenticatorCode: 'Authenticator code',
  enterTotp: (digits) => `Enter the ${digits}-digit code from your authenticator app.`,
  code: 'Code',
  emailCode: 'Email code',
  textMessageCode: 'Text message code',
  weSentCode: (digits, destination) => `We sent a ${digits}-digit code to ${destination}.`,
  weCanSendCode: (digits, destination) => `We can send a ${digits}-digit code to ${destination}.`,
  sendCode: 'Send code',
  resendCode: 'Resend code',
  resendCodeIn: (seconds) => `Resend code in ${seconds} s`,
  passkeyTitle: 'Sign in with a passkey',
  continueWithPasskey: 'Continue with a passkey',
  passkeyAutofillHint: 'Your saved passkeys also appear when you select the username field.',
  createAPasskey: 'Create a passkey',
  createPasskey: 'Create passkey',
  passkeyName: 'Passkey name',
  notNow: 'Not now',
  recoveryCode: 'Recovery code',
  recoveryCodeLeft: (remaining) => `${remaining} recovery code${remaining === 1 ? '' : 's'} left`,
  chooseNewPassword: 'Choose a new password',
  newPassword: 'New password',
  confirmNewPassword: 'Confirm new password',
  passwordsDoNotMatch: 'The passwords do not match.',
  logoutOtherSessions: 'Sign out of other devices',
  updatePassword: 'Update password',
  verifyEmail: 'Verify your email',
  weSentEmailCode: (digits, destination) => `Enter the ${digits}-digit code we sent to ${destination}.`,
  terms: 'Terms and conditions',
  readFullTerms: 'Read the full terms',
  accept: 'Accept',
  decline: 'Decline',
  approveOnPhone: 'Approve on your phone',
  pushSent: (device) => `We sent a sign-in request to ${device}.`,
  pushCanSend: (device) => `We can send a sign-in request to ${device}.`,
  pushChooseNumber: (number) => `Choose ${number} on your phone.`,
  pushWaiting: 'Waiting for your approval…',
  sendRequest: 'Send request',
  pinTitle: 'Enter your PIN',
  pinSubtitle: (length) => `Enter your ${length}-digit PIN.`,
  pinChooseTitle: 'Choose a PIN',
  pinChooseSubtitle: (length) => `Choose a ${length}-digit PIN.`,
  pinConfirm: 'Confirm PIN',
  chooseOrganization: 'Choose an organization',
  chooseOrganizationSubtitle: 'You belong to more than one organization. Which one do you want to use?',
  magicLinkCanSend: (destination) => `We can email a sign-in link to ${destination}.`,
  magicLinkSent: (destination) => `We emailed a sign-in link to ${destination}. Open it on any device to continue here.`,
  magicLinkWaiting: 'Waiting for you to open the link…',
  sendLink: 'Email me a link',
  sendAnotherLink: 'Send another link',
  sendAnotherLinkIn: (seconds) => `Send another link in ${seconds} s`,
  captchaVerifying: 'Verifying you’re not a bot…',
  continueInBrowser: 'Continue in a new window',
  completeInPopup: 'This step continues on the sign-in page. A window opens; come back here when you are done.',
  openWindow: 'Open window',
  attemptsLeft: (remaining) => `${remaining} attempt${remaining === 1 ? '' : 's'} left`,
  unsupported: (wireType) => `This sign-in step (${wireType}) is not supported here.`,
  alternative: (type) => alternatives[type] ?? type,
  createAccount: 'Create an account',
  forgotPassword: 'Forgot password?',
  backToSignIn: 'Back to sign in',
  signUpTitle: 'Create your account',
  resetPasswordTitle: 'Reset your password',
  confirmPassword: 'Confirm password',
  yourEmail: 'your email',
  yourPhone: 'your phone',
  errors: {
    invalid_credential: 'That did not work. Try again.',
    invalid_user: 'We do not know that user.',
    missing_credential: 'Fill in this field.',
    expired_code: 'The code expired. Send a new one.',
    resend_too_soon: 'Wait a moment before asking for another code.',
    password_mismatch: 'The passwords do not match.',
    invalid_password: 'That password does not meet the requirements.',
    denied: 'The request was denied on your phone.',
    expired: 'The request expired. Send a new one.',
    credential_locked: 'Too many attempts. Your PIN is locked.',
    pin_mismatch: 'The PINs do not match.',
    invalid_format: 'Enter digits only.',
    weak_pin: 'That PIN is too easy to guess.',
    network_error: 'We could not reach the server. Check your connection.',
    passkey_unavailable: 'Passkeys are not available in this browser.',
    rp_id_mismatch: 'Passkeys are not set up for this site.',
    invalid_profile: 'Some fields need attention.',
    invalid_organization: 'Choose one of your organizations.',
    invalid_captcha: 'The check did not pass. Trying again…',
    captcha_failed: 'This browser could not complete the check. Try again.',
    slow_down: 'Too many attempts. Wait a minute and try again.',
    web_fallback_failed: 'The sign-in window was blocked. Allow pop-ups for this site and try again.',
    access_denied: 'You are not allowed to do that.',
    unmet_authentication_requirements: 'This sign-in needs a stronger method than you have set up.',
  },
  loading: 'Loading…',
  retry: 'Try again',
  save: 'Save',
  saved: 'Saved.',
  edit: 'Edit',
  profileTitle: 'Personal info',
  credentialsTitle: 'Signing in',
  sessionsTitle: 'Devices',
  organizationsTitle: 'Organization',
  rename: 'Rename',
  remove: 'Remove',
  add: 'Add',
  change: 'Change',
  credentialLabel: 'Name',
  addedOn: (date) => `Added ${date}`,
  removeConfirm: (name) => `Remove ${name}?`,
  confirmItsYou: 'Confirm it’s you',
  thisDevice: 'This device',
  lastActive: (date) => `Last active ${date}`,
  signOutSession: 'Sign out',
  signOutOtherSessions: 'Sign out everywhere else',
  noOrganization: 'No organization',
  activeOrganization: 'Active organization',
  messages: {
    username: 'Username',
    email: 'Email',
    firstName: 'First name',
    lastName: 'Last name',
    'password-display-name': 'Password',
    'password-help-text': 'Sign in by entering your password.',
    'otp-display-name': 'Authenticator application',
    'otp-help-text': 'Enter a verification code from your authenticator application.',
    'webauthn-display-name': 'Security key',
    'webauthn-help-text': 'Use your security key to sign in.',
    'webauthn-passwordless-display-name': 'Passkey',
    'webauthn-passwordless-help-text': 'Use your passkey for passwordless sign in.',
    'recovery-authn-codes-display-name': 'Recovery codes',
    // Phase Two extensions.
    'push-mfa-display-name': 'Phone approval',
    'pin-display-name': 'PIN',
    'recovery-authn-codes-help-text': 'These codes can be used to regain access if you lose your second factor.',
    'error-invalid-email': 'Invalid email address.',
    'error-invalid-value': 'Invalid value.',
    'error-invalid-blank': 'Please specify a value.',
    'error-user-attribute-required': 'Please specify this field.',
    'error-invalid-length': 'Length must be between {1} and {2}.',
    'error-invalid-length-too-short': 'Minimum length is {1}.',
    'error-invalid-length-too-long': 'Maximum length is {2}.',
    'error-username-invalid-character': 'The value contains invalid characters.',
    'error-person-name-invalid-character': 'The value contains invalid characters.',
    'error-user-attribute-read-only': 'This field is read only.',
    'error-pattern-no-match': 'Invalid value.',
    'error-invalid-uri': 'Invalid URL.',
    'error-invalid-number': 'Invalid number.',
    'error-invalid-date': 'Invalid date.',
    'error-invalid-multivalued-size': 'Must have between {1} and {2} values.',
    usernameExistsMessage: 'Username already exists.',
    emailExistsMessage: 'Email already exists.',
    readOnlyUsernameMessage: 'You can’t update your username as it is read only.',
  },
};

/**
 * Keycloak sends message keys where a UI needs text: user-profile labels (`${firstName}`), credential
 * types (`otp-display-name`), validation errors (`error-invalid-email`, with parameters). Resolves one
 * through `strings.messages`, filling `{0}`, `{1}`… with the (themselves resolved) parameters; an
 * unknown key reads as words (`phoneNumber` → "Phone number"), and plain text stays as it is.
 */
export function keycloakMessage(strings: LoginStrings, text: string | undefined, params: readonly string[] = []): string {
  if (text === undefined || text === '') return '';
  const wrapped = /^\$\{(.+)\}$/.exec(text);
  const key = wrapped ? wrapped[1]! : text;
  const template = strings.messages[key];
  // `${key}` is always a key; a bare word-like token (`otp-display-name`) is one too, anything with
  // spaces is text the server already wrote.
  if (template === undefined) return wrapped !== null || /^[\w.-]+$/.test(key) ? humanizeKey(key) : text;
  return template.replace(/\{(\d+)\}/g, (_, i: string) => {
    const p = params[Number(i)];
    return p === undefined ? '' : keycloakMessage(strings, p);
  });
}

function humanizeKey(key: string): string {
  const words = key
    .replace(/^error-/, '')
    .replace(/-display-name$/, '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[-_.]+/g, ' ')
    .trim()
    .toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** A message for a challenge error or an SDK error code, falling back to the server's text. */
export function errorMessage(strings: LoginStrings, code: string | undefined, serverMessage?: string): string | undefined {
  if (code === undefined) return undefined;
  return serverMessage ?? strings.errors[code] ?? code;
}
