import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { defaultLoginStrings, essentialAcrClaims, parseChallenge, type ChallengeAnswer, type ChallengeOf, type JsonValue, type LoginResult } from '@p2-inc/keycloak-web';
import { CaptchaChallenge, KeycloakProvider, OrganizationSelectChallenge, OtpChallenge, SignIn, useKeycloak, type ChallengeProps } from '../src';
import { DEMO, DEMO_ALT, IT_PARAMETERS, exchange, loadTranscript, replay } from '../../keycloak-web/test/support';

afterEach(cleanup);

const ORG_METADATA = 'OrganizationIT.metadataAdvertisesOrganizationSelect';

function type(label: RegExp, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function submitForm() {
  const form = document.querySelector('form[data-kc-part="form"]');
  if (form === null) throw new Error('no form');
  fireEvent.submit(form);
}

function Status() {
  const { isAuthenticated, user } = useKeycloak();
  return <p data-testid="status">{isAuthenticated ? `in:${String(user?.preferred_username)}` : 'out'}</p>;
}

describe('<SignIn>', () => {
  it('walks username, password and TOTP and signs the user in', async () => {
    const { kc, transport } = replay(['NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri'], DEMO, {
      range: [1, 5],
    });
    const results: LoginResult[] = [];
    render(
      <KeycloakProvider kc={kc}>
        <Status />
        <SignIn parameters={IT_PARAMETERS} onResult={(r) => results.push(r)} />
      </KeycloakProvider>
    );
    expect(screen.getByTestId('status').textContent).toBe('out');

    await screen.findByLabelText(/username/i);
    expect(screen.getByLabelText(/username/i).getAttribute('autocomplete')).toBe('username');
    type(/username/i, 'alice');
    await act(async () => submitForm());

    await screen.findByLabelText(/^password$/i);
    expect(screen.getByText('Signing in as Alice Example')).toBeTruthy();
    expect(screen.getByLabelText(/^password$/i).getAttribute('autocomplete')).toBe('current-password');
    type(/^password$/i, 'alice-password');
    await act(async () => submitForm());

    await screen.findByLabelText(/code/i);
    expect(screen.getByLabelText(/code/i).getAttribute('autocomplete')).toBe('one-time-code');
    type(/code/i, '000000');
    await act(async () => submitForm());

    await waitFor(() => expect(results.length).toBe(1));
    if (results[0]!.kind === 'failed') throw results[0]!.error;
    await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('in:alice'));
    expect(document.querySelector('[data-kc-root]')?.getAttribute('data-kc-phase')).toBe('finished');
    expect(transport.remaining).toBe(0);
  });

  it('shows the server error on the challenge and keeps the form', async () => {
    const { kc } = replay(['NativeAuthIT.wrongPasswordRechallengesWithErrorDescriptorThenSucceeds'], DEMO);
    render(
      <KeycloakProvider kc={kc}>
        <SignIn parameters={IT_PARAMETERS} />
      </KeycloakProvider>
    );
    type(await screen.findByLabelText(/username/i).then(() => /username/i), 'alice');
    await act(async () => submitForm());
    await screen.findByLabelText(/^password$/i);
    type(/^password$/i, 'wrong');
    await act(async () => submitForm());
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toBeTruthy();
    expect(screen.getByLabelText(/^password$/i).getAttribute('aria-invalid')).toBe('true');
  });

  it('lets an app replace one challenge component and lists the alternatives', async () => {
    const { kc } = replay(['NativeAuthIT.q2_alternativesAreOfferedTogetherAndEitherCanBeAnswered'], DEMO_ALT);
    function MyPassword({ challenge }: ChallengeProps<'password'>) {
      return <p data-testid="custom">custom {challenge.wireType}</p>;
    }
    render(
      <KeycloakProvider kc={kc}>
        <SignIn parameters={IT_PARAMETERS} components={{ password: MyPassword }} />
      </KeycloakProvider>
    );
    type(await screen.findByLabelText(/username/i).then(() => /username/i), 'alice');
    await act(async () => submitForm());
    const alternatives = document.querySelector('[data-kc-part="alternatives"]');
    // Whatever the first entry is, the set offers at least one other way in.
    await waitFor(() => expect(document.querySelector('[data-kc-part="alternatives"]')).not.toBeNull());
    void alternatives;
    const buttons = [...document.querySelectorAll<HTMLButtonElement>('[data-kc-part="alternative"]')];
    const password = buttons.find((b) => b.dataset.kcChallenge === 'password');
    if (password) {
      fireEvent.click(password);
      expect((await screen.findByTestId('custom')).textContent).toBe('custom password');
    } else {
      expect(screen.getByTestId('custom')).toBeTruthy();
    }
  });
});

describe('<SignIn> title', () => {
  it('shows "Sign in" by default and hides the heading for title={null}', async () => {
    for (const [title, expected] of [[undefined, defaultLoginStrings.signIn], [null, null]] as const) {
      const { kc } = replay(['NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri'], DEMO, { range: [1, 5] });
      const { container, unmount } = render(
        <KeycloakProvider kc={kc}>
          <SignIn parameters={IT_PARAMETERS} title={title} />
        </KeycloakProvider>
      );
      await screen.findByLabelText(/username/i);
      expect(container.querySelector('[data-kc-part="title"]')?.textContent ?? null).toBe(expected);
      unmount();
    }
  });
});

describe('organization_select', () => {
  it('<SignIn> shows olga’s organizations with the first one chosen, without the account links', async () => {
    const { kc } = replay(['OrganizationIT.olgaPicksAnOrganization'], 'demo-native-org', { range: [1, 3], metadataFrom: ORG_METADATA });
    render(
      <KeycloakProvider kc={kc}>
        <SignIn parameters={{ scope: 'openid profile', deviceName: 'OrganizationIT', prompt: 'select_account' }} />
      </KeycloakProvider>
    );
    await screen.findByLabelText(/username/i);
    expect(await screen.findByRole('button', { name: 'Forgot password?' })).toBeTruthy();
    type(/username/i, 'olga');
    await act(async () => submitForm());
    await screen.findByLabelText(/^password$/i);
    type(/^password$/i, 'org-password');
    await act(async () => submitForm());
    await screen.findByText('Choose an organization');
    const radios = [...document.querySelectorAll<HTMLInputElement>('form[data-kc-challenge="organization_select"] input[type=radio]')];
    expect(radios.map((r) => r.parentElement!.textContent).sort()).toEqual(['Acme Inc.', 'Globex Corporation']);
    expect(radios.filter((r) => r.checked)).toHaveLength(1);
    expect((screen.getByRole('button', { name: 'Continue' }) as HTMLButtonElement).disabled).toBe(false);
    expect(document.querySelector('[data-kc-part="links"]')).toBeNull();
  });

  it('<SignIn> shows why a login was refused and starts over with "Try again"', async () => {
    // otto has no organization: refused after his password. Recorded twice: the attempt and the retry.
    const { kc, transport } = replay(['OrganizationIT.ottoHasNoOrganization', 'OrganizationIT.ottoHasNoOrganization'], 'demo-native-org', {
      metadataFrom: ORG_METADATA,
    });
    const results: LoginResult[] = [];
    render(
      <KeycloakProvider kc={kc}>
        <SignIn parameters={{ scope: 'openid profile', deviceName: 'OrganizationIT', prompt: 'select_account' }} onResult={(r) => results.push(r)} />
      </KeycloakProvider>
    );
    const attempt = async () => {
      await screen.findByLabelText(/username/i);
      type(/username/i, 'otto');
      await act(async () => submitForm());
      await screen.findByLabelText(/^password$/i);
      type(/^password$/i, 'org-password');
      await act(async () => submitForm());
    };
    await attempt();
    expect((await screen.findByRole('alert')).textContent).toBe('The user is not a member of any organization');
    expect(document.querySelector('[data-kc-root]')?.getAttribute('data-kc-phase')).toBe('finished');
    expect(document.querySelector('[data-kc-part="links"]')).toBeNull();
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Try again' })));
    await attempt();
    await screen.findByRole('alert');
    expect(results.map((r) => r.kind)).toEqual(['failed', 'failed']);
    expect(transport.remaining).toBe(0);
  });

  it('<SignIn> shows the refusal of an account_hint outside the user’s organizations', async () => {
    const name = 'OrganizationIT.aHintOutsideTheUsersOrganizationsEndsTheLogin';
    const hint = loadTranscript(name).exchanges[0]!.request.form?.account_hint as string;
    const { kc, transport } = replay([name], 'demo-native-org');
    render(
      <KeycloakProvider kc={kc}>
        <SignIn links={false} parameters={{ scope: 'openid profile', deviceName: 'OrganizationIT', accountHint: hint }} />
      </KeycloakProvider>
    );
    await screen.findByLabelText(/username/i);
    type(/username/i, 'omar');
    await act(async () => submitForm());
    await screen.findByLabelText(/^password$/i);
    type(/^password$/i, 'org-password');
    await act(async () => submitForm());
    expect((await screen.findByRole('alert')).textContent).toBe("account_hint does not name one of the user's organizations");
    expect(screen.getByRole('button', { name: 'Try again' })).toBeTruthy();
    expect(transport.remaining).toBe(0);
  });

  it('the screen shows the server’s refusal and answers with the chosen id', async () => {
    const t = loadTranscript('OrganizationIT.olgaPicksAnOrganization');
    const challenge = parseChallenge((exchange(t, 5).response.json as { challenges: JsonValue[] }).challenges[0]!) as ChallengeOf<'organization_select'>;
    const answers: ChallengeAnswer[] = [];
    render(
      <OrganizationSelectChallenge
        challenge={challenge}
        challenges={[challenge]}
        context={{ stepUp: false, raw: {} }}
        controller={undefined as never}
        strings={defaultLoginStrings}
        isSubmitting={false}
        submit={async (a) => void answers.push(a)}
      />
    );
    // The server's message wins over the default string, as for every challenge error.
    expect(screen.getByRole('alert').textContent).toBe("Not one of the user's organizations");
    const globex = challenge.params.organizations.find((o) => o.name === 'globex')!;
    fireEvent.click(screen.getByLabelText('Globex Corporation'));
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    expect(answers).toEqual([{ kind: 'organizationSelect', organizationId: globex.id }]);
  });
});

describe('claims', () => {
  it('passes an essential acr through parameters and fails with unmet_authentication_requirements', async () => {
    const { kc, transport } = replay(
      ['StepUpIT.anEssentialAcrTheFlowCannotReachEndsWithUnmetAuthenticationRequirements'],
      'demo-native-stepup'
    );
    const results: LoginResult[] = [];
    render(
      <KeycloakProvider kc={kc}>
        <SignIn parameters={{ ...IT_PARAMETERS, claims: essentialAcrClaims(['2']) }} onResult={(r) => results.push(r)} />
      </KeycloakProvider>
    );
    type(await screen.findByLabelText(/username/i).then(() => /username/i), 'bob');
    await act(async () => submitForm());
    await screen.findByLabelText(/^password$/i);
    type(/^password$/i, 'bob-password');
    await act(async () => submitForm());
    await waitFor(() => expect(results.length).toBe(1));
    const result = results[0]!;
    if (result.kind !== 'failed') throw new Error(`expected failed, got ${result.kind}`);
    expect(result.error.code).toBe('unmet_authentication_requirements');
    expect(transport.remaining).toBe(0);
  });
});

describe('magic_link', () => {
  it('offers the link next to the password, sends it and waits for it to be opened, without the account links', async () => {
    const { kc, transport } = replay(['MagicLinkIT.bobSignsInWithTheEmailedLink'], 'demo-native-magic-link', {
      range: [1, 3],
      metadataFrom: 'MagicLinkIT.metadataAdvertisesMagicLink',
    });
    render(
      <KeycloakProvider kc={kc}>
        <SignIn parameters={{ scope: 'openid profile', deviceName: 'NativeAuthIT' }} />
      </KeycloakProvider>
    );
    await screen.findByLabelText(/username/i);
    type(/username/i, 'bob');
    await act(async () => submitForm());
    await screen.findByLabelText(/^password$/i);
    expect(await screen.findByRole('button', { name: 'Forgot password?' })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Email me a sign-in link' }));
    expect(await screen.findByText('We can email a sign-in link to b***@example.com.')).toBeTruthy();
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Email me a link' })));

    expect(await screen.findByText(/We emailed a sign-in link to b\*\*\*@example\.com/)).toBeTruthy();
    expect(screen.getByText('Waiting for you to open the link…')).toBeTruthy();
    expect(document.querySelector('[data-kc-part="links"]')).toBeNull();
    expect(document.querySelector('[data-kc-challenge="magic_link"]')?.getAttribute('data-kc-status')).toBe('pending');
    expect(transport.remaining).toBe(0);
  });
});

describe('captcha', () => {
  it('solves the puzzle by itself, saying so, then asks for the username and signs cora in', async () => {
    const { kc, transport } = replay(['CaptchaIT.coraSolvesThePuzzleAndSignsIn'], 'demo-native-captcha', {
      metadataFrom: 'CaptchaIT.metadataAdvertisesCaptcha',
    });
    const results: LoginResult[] = [];
    render(
      <KeycloakProvider kc={kc}>
        <SignIn parameters={{ scope: 'openid profile', deviceName: 'NativeAuthIT' }} onResult={(r) => results.push(r)} />
      </KeycloakProvider>
    );
    expect(await screen.findByText('Verifying you’re not a bot…')).toBeTruthy();
    expect(document.querySelector('[data-kc-challenge="captcha"]')?.getAttribute('data-kc-status')).toBe('verifying');
    await screen.findByLabelText(/username/i, undefined, { timeout: 10_000 });
    expect(screen.queryByText('Verifying you’re not a bot…')).toBeNull();
    type(/username/i, 'cora');
    await act(async () => submitForm());
    await screen.findByLabelText(/^password$/i);
    type(/^password$/i, 'captcha-password');
    await act(async () => submitForm());
    await waitFor(() => expect(results.length).toBe(1));
    if (results[0]!.kind === 'failed') throw results[0]!.error;
    expect(transport.remaining).toBe(0);
  });

  it('offers to try again when the browser could not solve it', () => {
    const challenge = parseChallenge(
      (exchange(loadTranscript('CaptchaIT.coraSolvesThePuzzleAndSignsIn'), 1).response.json as { challenges: JsonValue[] }).challenges[0]!
    ) as ChallengeOf<'captcha'>;
    const solveCaptcha = vi.fn(() => Promise.resolve());
    const props = {
      challenge,
      challenges: [challenge],
      context: { stepUp: false, raw: {} },
      controller: { solveCaptcha } as unknown as ChallengeProps['controller'],
      strings: defaultLoginStrings,
      isSubmitting: false,
      verifying: false,
      submit: () => Promise.resolve(),
    } satisfies ChallengeProps<'captcha'>;
    render(<CaptchaChallenge {...props} />);
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(solveCaptcha).toHaveBeenCalledWith(challenge);
  });
});

describe('resend countdown', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('counts down from the cooldown the server sent, not from when the screen mounted', () => {
    vi.useFakeTimers({ now: 1_000_000 });
    const base = parseChallenge({
      type: 'otp',
      id: 'otp-email',
      params: { channel: 'email', destination_masked: 'a***@example.com', digits: 6, sent: true },
    }) as ChallengeOf<'otp'>;
    const props = (resendAllowedAt: number | undefined): ChallengeProps<'otp'> => {
      const challenge = { ...base, params: { ...base.params, resendAllowedAt } } as ChallengeOf<'otp'>;
      return {
        challenge,
        challenges: [challenge],
        context: { stepUp: false, raw: {} },
        controller: undefined as never,
        strings: defaultLoginStrings,
        isSubmitting: false,
        submit: async () => {},
      };
    };
    const view = render(<OtpChallenge {...props(undefined)} />);
    expect(screen.getByRole('button', { name: 'Resend code' })).toBeTruthy();
    // The code screen has been up for a while when the user asks for another code.
    act(() => vi.advanceTimersByTime(9_000));
    view.rerender(<OtpChallenge {...props(Date.now() + 5_000)} />);
    expect(screen.getByRole('button', { name: 'Resend code in 5 s' })).toBeTruthy();
    act(() => vi.advanceTimersByTime(1_000));
    expect(screen.getByRole('button', { name: 'Resend code in 4 s' })).toBeTruthy();
    act(() => vi.advanceTimersByTime(4_000));
    expect((screen.getByRole('button', { name: 'Resend code' }) as HTMLButtonElement).disabled).toBe(false);
  });
});
