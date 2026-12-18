import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { LoginController, defaultLoginStrings, parseChallenge, type ChallengeOf, type KeycloakWeb, type LoginResult } from '@p2-inc/keycloak-web';
import { KeycloakProvider, useKeycloak } from '@p2-inc/keycloak-web-react';
import { Credentials, Profile } from '@/components/keycloak-account';
import { OtpChallenge } from '@/components/keycloak-challenges';
import { SignIn } from '@/components/keycloak-sign-in';
import { DEMO, IT_PARAMETERS, replay } from '../../packages/keycloak-web/test/support';

// The registry's styled copies against the same recorded Keycloak exchanges as the React package.

afterEach(cleanup);

const ORG_METADATA = 'OrganizationIT.metadataAdvertisesOrganizationSelect';

function type(label: RegExp | string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function submit() {
  const form = document.querySelector('form');
  if (form === null) throw new Error('no form');
  fireEvent.submit(form);
}

function Status() {
  const { isAuthenticated, user } = useKeycloak();
  return <p data-testid="status">{isAuthenticated ? `in:${String(user?.preferred_username)}` : 'out'}</p>;
}

async function signInAda(kc: KeycloakWeb) {
  const controller = new LoginController(kc, { mode: { kind: 'login', parameters: IT_PARAMETERS } });
  await controller.start();
  const selected = () => {
    const phase = controller.state.phase;
    if (phase.kind !== 'challenges') throw new Error(`no challenges: ${phase.kind}`);
    return phase.selected;
  };
  await controller.submit({ kind: 'username', username: 'ada' }, selected());
  await controller.submit({ kind: 'password', password: 'alice-password' }, selected());
  await controller.submit({ kind: 'totp', code: '000000' }, selected());
  controller.dispose();
}

describe('registry <SignIn>', () => {
  it('walks username, password and TOTP in the card and signs the user in', async () => {
    const { kc, transport } = replay(['NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri'], DEMO, { range: [1, 5] });
    const results: LoginResult[] = [];
    render(
      <KeycloakProvider kc={kc}>
        <Status />
        <SignIn title="Sign in to Acme" links={false} parameters={IT_PARAMETERS} onResult={(r) => results.push(r)} />
      </KeycloakProvider>
    );
    expect(screen.getByText('Sign in to Acme')).toBeTruthy();
    await screen.findByLabelText(/username/i);
    expect(screen.getByLabelText(/username/i).getAttribute('autocomplete')).toBe('username');
    type(/username/i, 'alice');
    await act(async () => submit());

    await screen.findByLabelText(/^password$/i);
    expect(screen.getByText('Signing in as Alice Example')).toBeTruthy();
    expect(screen.getByLabelText(/^password$/i).getAttribute('autocomplete')).toBe('current-password');
    type(/^password$/i, 'alice-password');
    await act(async () => submit());

    await screen.findByLabelText(/code/i);
    type(/code/i, '000000');
    await act(async () => submit());

    await waitFor(() => expect(results.length).toBe(1));
    if (results[0]!.kind === 'failed') throw results[0]!.error;
    await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('in:alice'));
    expect(document.querySelector('[data-kc-phase]')?.getAttribute('data-kc-phase')).toBe('finished');
    expect(transport.remaining).toBe(0);
  });
});

describe('registry <SignIn> heading', () => {
  it('shows "Sign in" by default and no heading for title={null}, in the card and bare', async () => {
    for (const [props, expected] of [[{}, defaultLoginStrings.signIn], [{ title: null }, null], [{ title: null, bare: true }, null]] as const) {
      const { kc } = replay(['NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri'], DEMO, { range: [1, 5] });
      const { container, unmount } = render(
        <KeycloakProvider kc={kc}>
          <SignIn links={false} parameters={IT_PARAMETERS} {...props} />
        </KeycloakProvider>
      );
      await screen.findByLabelText(/username/i);
      const heading = container.querySelector('[data-slot="card-title"], h2');
      expect(heading?.textContent ?? null).toBe(expected);
      unmount();
    }
  });
});

describe('registry <Profile>', () => {
  it('shows the user profile, the refused field, then saves', async () => {
    const { kc, transport } = replay(['AccountIT.adaReadsHerProfileAndSavesIt'], DEMO);
    await signInAda(kc);
    render(
      <KeycloakProvider kc={kc}>
        <Profile />
      </KeycloakProvider>
    );
    expect(((await screen.findByLabelText('Email')) as HTMLInputElement).value).toBe('ada@example.com');
    expect((screen.getByLabelText('Username') as HTMLInputElement).disabled).toBe(true);

    type('Email', 'not-an-email');
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Save' })));
    expect(await screen.findByText('Invalid email address.')).toBeTruthy();
    expect(screen.getByLabelText('Email').getAttribute('aria-invalid')).toBe('true');

    type('Email', 'ada@example.com');
    type('First name', 'Adeline');
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Save' })));
    await screen.findByText('Saved.');
    expect((screen.getByLabelText('First name') as HTMLInputElement).value).toBe('Adeline');
    expect(transport.remaining).toBe(0);
  });
});

describe('registry <Credentials>', () => {
  it('lists the credential types, renames and removes the authenticator app', async () => {
    const { kc, transport } = replay(['AccountIT.adaRenamesAndRemovesHerAuthenticatorApp'], DEMO);
    await signInAda(kc);
    render(
      <KeycloakProvider kc={kc}>
        <Credentials maxAuthAge={Number.POSITIVE_INFINITY} />
      </KeycloakProvider>
    );
    const otp = await waitFor(() => {
      const el = document.querySelector<HTMLElement>('[data-kc-credential-type="otp"]');
      if (el === null) throw new Error('no otp type');
      return el;
    });
    expect(within(otp).getByRole('heading').textContent).toBe('Authenticator application');

    fireEvent.click(within(otp).getByRole('button', { name: 'Rename' }));
    fireEvent.change(otp.querySelector('input[name="label"]')!, { target: { value: 'Work phone' } });
    await act(async () => fireEvent.click(within(otp).getByRole('button', { name: 'Save' })));
    await waitFor(() => expect(within(otp).getByText('Work phone')).toBeTruthy());

    fireEvent.click(within(otp).getByRole('button', { name: 'Remove' }));
    await act(async () => fireEvent.click(within(otp).getByRole('button', { name: 'Remove' })));
    await waitFor(() => expect(document.querySelector('[data-kc-credential-type="otp"] li')).toBeNull());
    expect(transport.remaining).toBe(0);
  });
});

describe('registry organization_select', () => {
  it('lists olga’s organizations as radios, one chosen, after username and password, without the account links', async () => {
    const { kc } = replay(['OrganizationIT.olgaPicksAnOrganization'], 'demo-native-org', { range: [1, 3], metadataFrom: ORG_METADATA });
    render(
      <KeycloakProvider kc={kc}>
        <SignIn parameters={{ scope: 'openid profile', deviceName: 'OrganizationIT', prompt: 'select_account' }} />
      </KeycloakProvider>
    );
    await screen.findByLabelText(/username/i);
    expect(await screen.findByRole('button', { name: 'Forgot password?' })).toBeTruthy();
    type(/username/i, 'olga');
    await act(async () => submit());
    await screen.findByLabelText(/^password$/i);
    type(/^password$/i, 'org-password');
    await act(async () => submit());
    await screen.findByText('Choose an organization');
    const radios = [...document.querySelectorAll<HTMLInputElement>('form[data-kc-challenge="organization_select"] input[type=radio]')];
    expect(radios.map((r) => r.parentElement!.textContent).sort()).toEqual(['Acme Inc.', 'Globex Corporation']);
    expect(radios.filter((r) => r.checked)).toHaveLength(1);
    expect((screen.getByRole('button', { name: 'Continue' }) as HTMLButtonElement).disabled).toBe(false);
    expect(screen.queryByRole('button', { name: 'Forgot password?' })).toBeNull();
  });

  it('shows why a login was refused and starts over with "Try again"', async () => {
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
      await act(async () => submit());
      await screen.findByLabelText(/^password$/i);
      type(/^password$/i, 'org-password');
      await act(async () => submit());
    };
    await attempt();
    expect((await screen.findByRole('alert')).textContent).toBe('The user is not a member of any organization');
    expect(screen.queryByRole('button', { name: 'Forgot password?' })).toBeNull();
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Try again' })));
    await attempt();
    await screen.findByRole('alert');
    expect(results.map((r) => r.kind)).toEqual(['failed', 'failed']);
    expect(transport.remaining).toBe(0);
  });
});

describe('registry magic_link', () => {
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
    await act(async () => submit());
    await screen.findByLabelText(/^password$/i);
    expect(await screen.findByRole('button', { name: 'Forgot password?' })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Email me a sign-in link' }));
    expect(await screen.findByText('We can email a sign-in link to b***@example.com.')).toBeTruthy();
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Email me a link' })));

    expect(await screen.findByText(/We emailed a sign-in link to b\*\*\*@example\.com/)).toBeTruthy();
    expect(screen.getByText('Waiting for you to open the link…')).toBeTruthy();
    expect(document.querySelector('[data-kc-challenge="magic_link"]')?.getAttribute('data-kc-status')).toBe('pending');
    expect(screen.queryByRole('button', { name: 'Forgot password?' })).toBeNull();
    expect(transport.remaining).toBe(0);
  });
});

describe('registry captcha', () => {
  it('solves the puzzle by itself, saying so, then signs cora in', async () => {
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
    type(/username/i, 'cora');
    await act(async () => submit());
    await screen.findByLabelText(/^password$/i);
    type(/^password$/i, 'captcha-password');
    await act(async () => submit());
    await waitFor(() => expect(results.length).toBe(1));
    if (results[0]!.kind === 'failed') throw results[0]!.error;
    expect(transport.remaining).toBe(0);
  });
});

describe('registry resend countdown', () => {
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
    const props = (resendAllowedAt: number | undefined) => {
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
    act(() => vi.advanceTimersByTime(9_000));
    view.rerender(<OtpChallenge {...props(Date.now() + 5_000)} />);
    expect(screen.getByRole('button', { name: 'Resend code in 5 s' })).toBeTruthy();
    act(() => vi.advanceTimersByTime(1_000));
    expect(screen.getByRole('button', { name: 'Resend code in 4 s' })).toBeTruthy();
    act(() => vi.advanceTimersByTime(4_000));
    expect((screen.getByRole('button', { name: 'Resend code' }) as HTMLButtonElement).disabled).toBe(false);
  });
});

describe('registry account widget headings', () => {
  it('shows the default heading and none for title={null}', async () => {
    const { kc } = replay(['AccountIT.adaReadsHerProfileAndSavesIt'], DEMO);
    await signInAda(kc);
    const { rerender } = render(
      <KeycloakProvider kc={kc}>
        <Profile />
      </KeycloakProvider>
    );
    await screen.findByLabelText('Email');
    expect(screen.getByText(defaultLoginStrings.profileTitle)).toBeTruthy();
    rerender(
      <KeycloakProvider kc={kc}>
        <Profile title={null} />
      </KeycloakProvider>
    );
    expect(screen.queryByText(defaultLoginStrings.profileTitle)).toBeNull();
  });
});
