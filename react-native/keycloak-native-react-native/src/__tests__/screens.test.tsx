import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { KeycloakNative, setNativeModuleForTesting } from '../KeycloakNative';
import { parseChallenge, parseFlowContext, type JsonObject } from '../model';
import {
  DefaultChallengeScreen,
  type ChallengePresentationProps,
} from '../ui/DefaultScreens';
import { PushApprovalsScreen } from '../ui/PushApprovals';
import { englishStrings, germanStrings, stringsForLocale } from '../ui/strings';
import { TranscriptNative } from './support/TranscriptNative';
import { loadTranscript } from './support/transcripts';

/** Renders one default screen with recorded calls instead of a flow. */
function render(
  descriptor: JsonObject,
  context: JsonObject = {},
  overrides: Partial<ChallengePresentationProps> = {}
) {
  const challenge = parseChallenge(descriptor)!;
  const calls: unknown[][] = [];
  const record =
    (name: string) =>
    (...args: unknown[]) =>
      calls.push([name, ...args]);
  const props: ChallengePresentationProps = {
    challenge,
    challenges: [challenge],
    alternatives: [],
    flowContext: parseFlowContext(context),
    isSubmitting: false,
    isVerifying: false,
    isStepUp: false,
    offersSavedPasswords: true,
    strings: englishStrings,
    submit: record('submit'),
    usePasskey: record('usePasskey'),
    registerPasskey: record('registerPasskey'),
    enrollPush: record('enrollPush'),
    solveCaptcha: record('solveCaptcha'),
    useSavedPassword: record('useSavedPassword'),
    switchTo: record('switchTo'),
    cancel: record('cancel'),
    ...overrides,
  };
  let tree: ReactTestRenderer;
  act(() => {
    tree = create(<DefaultChallengeScreen {...props} />);
  });
  const byId = (id: string) =>
    tree.root.find(
      (n) =>
        n.props.testID === id &&
        (n.props.onPress !== undefined || n.props.onChangeText !== undefined)
    );
  const has = (id: string) =>
    tree.root.findAll((n) => n.props.testID === id).length > 0;
  const text = () =>
    tree.root
      .findAll((n) => typeof n.props.children === 'string')
      .map((n) => n.props.children as string);
  mounted.push(tree!);
  return { tree: tree!, calls, byId, has, text };
}

const mounted: ReactTestRenderer[] = [];

afterEach(() => {
  act(() => mounted.splice(0).forEach((t) => t.unmount()));
  setNativeModuleForTesting(undefined);
  jest.useRealTimers();
});

describe('default screens', () => {
  it('otp: send first, then the code with a resend cooldown', () => {
    const notSent = render({
      type: 'otp',
      id: 'o',
      params: { channel: 'sms', digits: 6, sent: false },
    });
    expect(notSent.text()).toContain(
      'We can send a 6-digit code to your phone.'
    );
    act(() => notSent.byId('kc-otp-send').props.onPress());
    expect(notSent.calls).toEqual([['submit', { kind: 'otpResend' }]]);

    const sent = render({
      type: 'otp',
      id: 'o',
      params: {
        channel: 'email',
        digits: 6,
        sent: true,
        destination_masked: 'b***@example.com',
        resend_allowed_at: Date.now() / 1000 + 30,
      },
    });
    expect(sent.text()).toContain(
      'We sent a 6-digit code to b***@example.com.'
    );
    expect(sent.byId('kc-otp-resend').props.disabled).toBe(true);
    expect(sent.text().some((t) => /^Resend code in (29|30) s$/.test(t))).toBe(
      true
    );
    act(() => sent.byId('kc-otp').props.onChangeText('12x3456'));
    act(() => sent.byId('kc-otp-submit').props.onPress());
    expect(sent.calls).toEqual([['submit', { kind: 'otp', code: '123456' }]]);
  });

  it('push: shows the number and polls every poll_interval', () => {
    jest.useFakeTimers();
    const s = render({
      type: 'push',
      id: 'p',
      params: {
        sent: true,
        cid: 'c',
        poll_interval: 2,
        status: 'pending',
        user_verification: { type: 'number_match', number: '42' },
        devices: [{ label: 'Pixel' }],
      },
    });
    expect(s.text()).toContain('42');
    expect(s.text()).toContain(
      'We sent a sign-in request to Pixel. Approve it there to continue.'
    );
    act(() => {
      jest.advanceTimersByTime(4100);
    });
    expect(s.calls).toEqual([
      ['submit', { kind: 'pushPoll' }],
      ['submit', { kind: 'pushPoll' }],
    ]);
    act(() => s.tree.unmount());
  });

  it('passkey and passkey_registration run the native ceremonies; an offer can be skipped', () => {
    const passkey = render({
      type: 'passkey',
      id: 'pk',
      params: { challenge: 'abc', rp_id: 'example.com', allow_credentials: [] },
    });
    expect(passkey.text()).toContain('Use a passkey saved on this device.');
    act(() => passkey.byId('kc-use-passkey').props.onPress());
    expect(passkey.calls).toEqual([['usePasskey']]);

    const registration = render({
      type: 'passkey_registration',
      id: 'native-passkey-register',
      skippable: true,
      params: {
        challenge: 'abc',
        rp: { id: 'example.com', name: 'Demo' },
        user: { id: 'u', name: 'bob' },
      },
    });
    expect(registration.text()).toContain(
      'Sign in faster next time: create a passkey for bob on this device.'
    );
    act(() =>
      registration.byId('kc-passkey-label').props.onChangeText(' Phone ')
    );
    act(() => registration.byId('kc-create-passkey').props.onPress());
    act(() => registration.byId('kc-skip').props.onPress());
    expect(registration.calls).toEqual([
      ['registerPasskey', 'Phone'],
      ['submit', { kind: 'skip' }],
    ]);
  });

  it('push_enrollment enrolls with a default device name', () => {
    const s = render(
      { type: 'push_enrollment', id: 'native-push-enroll', params: {} },
      { client_name: 'Demo app' }
    );
    expect(s.text()).toContain(
      'Demo app asks you to enroll this device so you can approve sign-ins from here.'
    );
    act(() => s.byId('kc-push-enroll').props.onPress());
    expect(s.calls).toEqual([['enrollPush', 'This device']]);
  });

  it('update_password: hints, mismatch, submit', () => {
    const s = render(
      {
        type: 'update_password',
        id: 'native-update-password',
        params: { username: 'carol', policy: { length: 8 } },
      },
      { username: 'carol' }
    );
    expect(s.text()).toContain('• At least 8 characters');
    act(() => s.byId('kc-new-password').props.onChangeText('password-1'));
    act(() =>
      s.byId('kc-new-password-confirm').props.onChangeText('password-2')
    );
    expect(s.text()).toContain('Passwords do not match');
    expect(s.byId('kc-update-password').props.disabled).toBe(true);
    act(() =>
      s.byId('kc-new-password-confirm').props.onChangeText('password-1')
    );
    act(() => s.byId('kc-update-password').props.onPress());
    expect(s.calls).toEqual([
      [
        'submit',
        {
          kind: 'updatePassword',
          password: 'password-1',
          confirm: 'password-1',
        },
      ],
    ]);
  });

  it('verify_email, terms and recovery_code', () => {
    const verify = render({
      type: 'verify_email',
      id: 'v',
      params: { email_masked: 'g***@example.com', digits: 6, sent: false },
    });
    expect(verify.text()).toContain(
      'We need to send a 6-digit code to g***@example.com.'
    );
    act(() => verify.byId('kc-verify-email-resend').props.onPress());
    expect(verify.calls).toEqual([['submit', { kind: 'verifyEmailResend' }]]);

    const terms = render({
      type: 'terms',
      id: 't',
      params: { text: 'Be nice.', version: '2' },
    });
    expect(terms.text()).toEqual(
      expect.arrayContaining(['Be nice.', 'Version 2'])
    );
    act(() => terms.byId('kc-terms-decline').props.onPress());
    act(() => terms.byId('kc-terms-accept').props.onPress());
    expect(terms.calls).toEqual([
      ['submit', { kind: 'terms', accepted: false }],
      ['submit', { kind: 'terms', accepted: true }],
    ]);

    const recovery = render({
      type: 'recovery_code',
      id: 'r',
      params: { remaining: 1, warning_threshold: 2 },
    });
    expect(recovery.has('kc-recovery-low')).toBe(true);
    act(() =>
      recovery.byId('kc-recovery-code').props.onChangeText(' abcd-efgh ')
    );
    act(() => recovery.byId('kc-recovery-code-submit').props.onPress());
    expect(recovery.calls).toEqual([
      ['submit', { kind: 'recoveryCode', code: 'abcd-efgh' }],
    ]);
  });

  it('shows the descriptor error, the attempts left and the context line', () => {
    const s = render(
      {
        type: 'password',
        id: 'pw',
        error: { code: 'invalid_credential', message: 'Invalid password' },
        retry: { remaining: 2 },
      },
      { username: 'alice', display_name: 'Alice' }
    );
    expect(s.text()).toEqual(
      expect.arrayContaining([
        'Signing in as Alice',
        'Invalid password',
        '2 attempts left',
      ])
    );
    act(() => s.byId('kc-use-saved-password').props.onPress());
    expect(s.calls).toEqual([['useSavedPassword']]);
  });

  it('pin: keypad entry submits when every slot is filled; known errors are localized', () => {
    const s = render({
      type: 'pin',
      id: 'p',
      error: { code: 'invalid_credential', message: 'Invalid PIN' },
      retry: { remaining: 4 },
      params: { length: 4 },
    });
    expect(s.text()).toEqual(
      expect.arrayContaining([
        'Enter your PIN',
        'Enter your 4-digit PIN.',
        'Incorrect PIN',
        '4 attempts left',
      ])
    );
    expect(s.text()).not.toContain('Invalid PIN');
    const slots = () =>
      s.tree.root.find((n) => n.props.testID === 'kc-pin-slots').props
        .accessibilityLabel;
    expect(slots()).toBe('0 of 4 digits entered');
    act(() => s.byId('kc-pin-key-1').props.onPress());
    act(() => s.byId('kc-pin-key-9').props.onPress());
    act(() => s.byId('kc-pin-delete').props.onPress());
    expect(slots()).toBe('1 of 4 digits entered');
    expect(s.calls).toEqual([]);
    for (const d of ['2', '3', '4'])
      act(() => s.byId(`kc-pin-key-${d}`).props.onPress());
    expect(s.calls).toEqual([['submit', { kind: 'pin', pin: '1234' }]]);
    expect(slots()).toBe('0 of 4 digits entered');
  });

  it('pin: a locked PIN explains the reset and offers only cancel', () => {
    const s = render({
      type: 'pin',
      id: 'p',
      error: { code: 'credential_locked', message: 'PIN locked' },
      retry: { remaining: 0 },
      params: { length: 4 },
    });
    expect(s.text()).toEqual(
      expect.arrayContaining(['PIN locked', 'Too many incorrect PINs.'])
    );
    expect(s.has('kc-pin-locked')).toBe(true);
    expect(s.has('kc-pin-slots')).toBe(false);
    expect(s.has('kc-pin-key-1')).toBe(false);
    expect(s.has('kc-retry')).toBe(false);
    act(() => s.byId('kc-cancel').props.onPress());
    expect(s.calls).toEqual([['cancel']]);
  });

  it('pin_setup: enter, confirm; a local mismatch starts over without a round trip', () => {
    const s = render({
      type: 'pin_setup',
      id: 'native-configure-pin',
      error: { code: 'weak_pin', message: 'This PIN is too easy to guess.' },
      params: { length: 4 },
    });
    expect(s.text()).toEqual(
      expect.arrayContaining([
        'Choose a PIN',
        'This PIN is too easy to guess. Choose another one.',
      ])
    );
    const type = (digits: string) => {
      for (const d of digits)
        act(() => s.byId(`kc-pin-key-${d}`).props.onPress());
    };
    type('2580');
    expect(s.text()).toContain('Confirm your PIN');
    type('2581');
    expect(s.calls).toEqual([]);
    expect(s.has('kc-pin-mismatch')).toBe(true);
    expect(s.text()).toContain('Choose a PIN');
    type('2580');
    expect(s.has('kc-pin-mismatch')).toBe(false);
    // Deleting past the start of the confirmation goes back to the first entry.
    act(() => s.byId('kc-pin-delete').props.onPress());
    expect(s.text()).toContain('Choose a PIN');
    type('2580');
    type('2580');
    expect(s.calls).toEqual([
      ['submit', { kind: 'pinSetup', pin: '2580', confirm: '2580' }],
    ]);
  });

  it('pin_setup: a server error without a localized text shows the message; skippable offers Not now', () => {
    const s = render({
      type: 'pin_setup',
      id: 'native-configure-pin',
      skippable: true,
      error: { code: 'x_policy', message: 'Not allowed here' },
      params: { length: 6 },
    });
    expect(s.text()).toEqual(
      expect.arrayContaining([
        'Not allowed here',
        'Choose a 6-digit PIN. Avoid easy sequences like 1234 or 1111.',
      ])
    );
    act(() => s.byId('kc-skip').props.onPress());
    expect(s.calls).toEqual([['submit', { kind: 'skip' }]]);
  });

  it('organization_select: lists display names, preselects the active one, Continue answers', () => {
    const s = render({
      type: 'organization_select',
      id: 'o',
      params: {
        organizations: [
          { id: 'a1', name: 'acme', display_name: 'Acme Inc.' },
          { id: 'g1', name: 'globex' },
        ],
        active_id: 'g1',
      },
    });
    expect(s.text()).toEqual(
      expect.arrayContaining([
        'Choose an organization',
        'Select the organization to sign in to.',
        'Acme Inc.',
        'globex',
      ])
    );
    const selected = (id: string) =>
      s.byId(`kc-organization-${id}`).props.accessibilityState.selected;
    expect(selected('g1')).toBe(true);
    expect(selected('a1')).toBe(false);
    act(() => s.byId('kc-organization-a1').props.onPress());
    expect(selected('a1')).toBe(true);
    expect(selected('g1')).toBe(false);
    expect(s.calls).toEqual([]);
    act(() => s.byId('kc-organization-submit').props.onPress());
    expect(s.calls).toEqual([
      ['submit', { kind: 'organizationSelect', organizationId: 'a1' }],
    ]);
  });

  it('organization_select: nothing preselected disables Continue; known errors are localized', () => {
    const s = render({
      type: 'organization_select',
      id: 'o',
      error: {
        code: 'invalid_organization',
        message: "Not one of the user's organizations",
      },
      params: {
        organizations: [
          { id: 'a1', name: 'acme' },
          { id: 'g1', name: 'globex' },
        ],
      },
    });
    expect(s.text()).toContain(
      'You are not a member of that organization. Choose another one.'
    );
    expect(s.text()).not.toContain("Not one of the user's organizations");
    expect(s.byId('kc-organization-submit').props.disabled).toBe(true);
    act(() => s.byId('kc-organization-submit').props.onPress());
    expect(s.calls).toEqual([]);
    act(() => s.byId('kc-organization-g1').props.onPress());
    act(() => s.byId('kc-organization-submit').props.onPress());
    expect(s.calls).toEqual([
      ['submit', { kind: 'organizationSelect', organizationId: 'g1' }],
    ]);
  });

  it('magic_link: send first; then wait, polling once per poll_interval, with Check now and the resend cooldown', () => {
    const notSent = render({
      type: 'magic_link',
      id: 'm',
      params: {
        poll_interval: 2,
        email_masked: 'b***@example.com',
        sent: false,
      },
    });
    expect(notSent.text()).toEqual(
      expect.arrayContaining([
        'Sign in with a link',
        'We can email a sign-in link to b***@example.com.',
      ])
    );
    expect(notSent.has('kc-magic-link-waiting')).toBe(false);
    act(() => notSent.byId('kc-magic-link-send').props.onPress());
    expect(notSent.calls).toEqual([['submit', { kind: 'magicLinkSend' }]]);

    jest.useFakeTimers();
    const pending = render({
      type: 'magic_link',
      id: 'm',
      params: {
        poll_interval: 2,
        email_masked: 'b***@example.com',
        sent: true,
        status: 'pending',
        expires_at: Date.now() / 1000 + 600,
        resend_allowed_at: Date.now() / 1000 + 30,
      },
    });
    expect(pending.text()).toEqual(
      expect.arrayContaining([
        'We emailed a sign-in link to b***@example.com. Open it on any device to continue here.',
        'Waiting for you to open the link…',
      ])
    );
    expect(pending.byId('kc-magic-link-send').props.disabled).toBe(true);
    expect(
      pending.text().some((t) => /^Send another link in (29|30) s$/.test(t))
    ).toBe(true);
    act(() => {
      jest.advanceTimersByTime(2100);
    });
    // One poll per round trip: without a new challenge or a finished submit, no second poll.
    act(() => {
      jest.advanceTimersByTime(4000);
    });
    expect(pending.calls).toEqual([['submit', { kind: 'magicLinkPoll' }]]);
    act(() => pending.byId('kc-magic-link-poll').props.onPress());
    expect(pending.calls).toHaveLength(2);
    expect(pending.calls[1]).toEqual(['submit', { kind: 'magicLinkPoll' }]);
    act(() => pending.tree.unmount());
  });

  it('magic_link: expired and resend_too_soon are localized', () => {
    const expired = render({
      type: 'magic_link',
      id: 'm',
      error: {
        code: 'expired',
        message: 'No sign-in link is pending; request a new one',
      },
      params: { poll_interval: 2, sent: false },
    });
    expect(expired.text()).toEqual(
      expect.arrayContaining([
        'The link expired. Send a new one.',
        'We can email a sign-in link to your email address.',
        'Email me a link',
      ])
    );
    expect(expired.text()).not.toContain(
      'No sign-in link is pending; request a new one'
    );
    const tooSoon = render({
      type: 'magic_link',
      id: 'm',
      error: { code: 'resend_too_soon', message: 'Wait' },
      params: { poll_interval: 2, sent: true, status: 'pending' },
    });
    expect(tooSoon.text()).toContain(
      'Wait a moment before asking for another link.'
    );
    expect(tooSoon.text()).toContain('Send another link');
  });

  it('unknown types get the update screen', () => {
    const s = render({ type: 'x_face_scan', id: 'x' });
    expect(s.text()).toContain(
      "This version of the app cannot handle the 'x_face_scan' sign-in method. Update the app or sign in on the web."
    );
  });
});

describe('strings', () => {
  it('picks German for de locales and English otherwise', () => {
    expect(stringsForLocale('de-AT')).toBe(germanStrings);
    expect(stringsForLocale('en-US')).toBe(englishStrings);
    expect(stringsForLocale(undefined)).toBe(englishStrings);
    expect(germanStrings.attemptsLeft(1)).toBe('Noch 1 Versuch');
  });

  it('the catalogues have the same keys', () => {
    expect(Object.keys(germanStrings).sort()).toEqual(
      Object.keys(englishStrings).sort()
    );
  });
});

describe('PushApprovalsScreen', () => {
  it('lists the pending approval with its numbers and approves one', async () => {
    const native = new TranscriptNative(
      loadTranscript(
        'PushMfaIT.scenarioB_aNativeLoginOffersPushWithNumberMatch'
      )
    );
    setNativeModuleForTesting(native);
    const kc = KeycloakNative.configure({
      issuer: 'http://localhost:8080/realms/demo',
      clientId: 'demo-native',
    });
    jest.spyOn(Date, 'now').mockReturnValue(1793997707000);
    const responded: string[] = [];
    let tree: ReactTestRenderer;
    await act(async () => {
      tree = create(
        <PushApprovalsScreen
          kc={kc}
          onResponded={(_, status) => responded.push(status)}
        />
      );
    });
    mounted.push(tree!);
    for (let i = 0; i < 3; i += 1) await act(async () => {});
    const numberIds = () => [
      ...new Set(
        tree!.root
          .findAll(
            (n) =>
              typeof n.props.testID === 'string' &&
              n.props.testID.startsWith('kc-push-number-')
          )
          .map((n) => n.props.testID as string)
      ),
    ];
    const press = (id: string) =>
      tree!.root
        .findAll(
          (n) => n.props.testID === id && n.props.onPress !== undefined
        )[0]!
        .props.onPress();
    expect(numberIds()).toHaveLength(3);
    // The recording answers the first response with a mismatch, the second with approved.
    await act(async () => press(numberIds()[0]!));
    expect(native.pushResponses).toHaveLength(1);
    expect(numberIds()).toHaveLength(3);
    await act(async () => press(numberIds()[1]!));
    expect(responded).toEqual(['approved']);
    expect(
      tree!.root.findAll((n) => n.props.testID === 'kc-push-no-approvals')
        .length
    ).toBeGreaterThan(0);
    jest.restoreAllMocks();
  });
});

const PUZZLE = {
  vendor: 'altcha',
  algorithm: 'SHA-512',
  challenge: 'ab',
  salt: 's?alg=SHA-512&max=1000&',
  maxnumber: 1000,
  signature: 'sig',
};

describe('captcha screen (spec/03 §4.22)', () => {
  it('solves on mount while it shows Verifying, and stops the search on unmount', () => {
    const s = render(
      { type: 'captcha', id: 'c', params: PUZZLE },
      {},
      { isVerifying: true }
    );
    expect(s.text()).toEqual(
      expect.arrayContaining(['Security check', 'Verifying you’re not a bot…'])
    );
    expect(s.has('kc-captcha-retry')).toBe(false);
    expect(s.calls).toHaveLength(1);
    expect(s.calls[0]![0]).toBe('solveCaptcha');
    const signal = s.calls[0]![1] as AbortSignal;
    expect(signal.aborted).toBe(false);
    act(() => s.tree.unmount());
    expect(signal.aborted).toBe(true);
  });

  it('a refused answer comes as a fresh puzzle, which a new screen solves again; the error is localized', () => {
    const invalid = render(
      {
        type: 'captcha',
        id: 'c',
        error: {
          code: 'invalid_captcha',
          message: 'The verification failed; solve the new puzzle',
        },
        params: PUZZLE,
      },
      {},
      { isVerifying: true }
    );
    expect(invalid.text()).toContain('The check did not pass. Trying again…');
    expect(invalid.text()).not.toContain(
      'The verification failed; solve the new puzzle'
    );
    expect(invalid.calls.map((c) => c[0])).toEqual(['solveCaptcha']);

    const missing = render({
      type: 'captcha',
      id: 'c',
      error: { code: 'missing_credential', message: 'payload is required' },
      params: PUZZLE,
    });
    expect(missing.text()).toContain('The check did not pass. Trying again…');
    const expired = render({
      type: 'captcha',
      id: 'c',
      error: { code: 'expired', message: 'Expired' },
      params: PUZZLE,
    });
    expect(expired.text()).toContain('The check expired. Trying again…');
  });

  it('after captcha_failed (not verifying) offers Try again, which solves once more', () => {
    const s = render({ type: 'captcha', id: 'c', params: PUZZLE });
    expect(s.has('kc-captcha-verifying')).toBe(false);
    const first = s.calls[0]![1] as AbortSignal;
    act(() => s.byId('kc-captcha-retry').props.onPress());
    expect(s.calls.map((c) => c[0])).toEqual(['solveCaptcha', 'solveCaptcha']);
    // The earlier attempt is stopped, if it still runs.
    expect(first.aborted).toBe(true);
    expect((s.calls[1]![1] as AbortSignal).aborted).toBe(false);
  });

  it('a vendor this version cannot solve asks for an update and solves nothing', () => {
    const s = render({
      type: 'captcha',
      id: 'c',
      params: { vendor: 'hcaptcha' },
    });
    expect(s.text()).toEqual(
      expect.arrayContaining([
        'Update required',
        "This version of the app cannot handle the 'captcha' sign-in method. Update the app or sign in on the web.",
      ])
    );
    expect(s.calls).toEqual([]);
  });

  it('German strings', () => {
    expect(germanStrings.captchaVerifying).toBe(
      'Wir prüfen, dass Sie kein Bot sind …'
    );
    expect(germanStrings.captchaTitle).toBe('Sicherheitsprüfung');
    expect(germanStrings.captchaFailedRetrying).toBe(
      'Die Prüfung ist fehlgeschlagen. Neuer Versuch …'
    );
    expect(germanStrings.captchaExpiredRetrying).toBe(
      'Die Prüfung ist abgelaufen. Neuer Versuch …'
    );
    expect(germanStrings.tryAgain).toBe('Erneut versuchen');
    expect(stringsForLocale('de-AT').captchaVerifying).toBe(
      germanStrings.captchaVerifying
    );
  });
});
