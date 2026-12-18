import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fireEvent, screen, waitFor, within } from '@testing-library/dom';
import { mount } from '@vue/test-utils';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { h, nextTick } from 'vue';
import { KeycloakWeb, LoginController, MemoryStore, defaultLoginStrings, parseChallenge, type ChallengeOf, type LoginResult } from '@p2-inc/keycloak-web';
import { Credentials, Profile, Sessions } from '@/components/keycloak-account';
import { OtpChallenge } from '@/components/keycloak-challenges';
import { SignIn, StepUpDialog } from '@/components/keycloak-sign-in';
import { DEMO, IT_PARAMETERS, replay } from '../../packages/keycloak-web/test/support';
import { cleanup, click, flush, renderWith, Status, submit, track, type } from './support';

// The registry's styled copies against the same recorded Keycloak exchanges as the Vue components and the React registry.

afterEach(cleanup);

const ORG_METADATA = 'OrganizationIT.metadataAdvertisesOrganizationSelect';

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
    renderWith(kc, () => [
      h(Status),
      h(SignIn, { title: 'Sign in to Acme', links: false, parameters: IT_PARAMETERS, onResult: (r: LoginResult) => results.push(r) }),
    ]);
    expect(screen.getByText('Sign in to Acme')).toBeTruthy();
    await screen.findByLabelText(/username/i);
    expect(screen.getByLabelText(/username/i).getAttribute('autocomplete')).toBe('username');
    await type(/username/i, 'alice');
    await submit();

    await screen.findByLabelText(/^password$/i);
    expect(screen.getByText('Signing in as Alice Example')).toBeTruthy();
    expect(screen.getByLabelText(/^password$/i).getAttribute('autocomplete')).toBe('current-password');
    await type(/^password$/i, 'alice-password');
    await submit();

    await screen.findByLabelText(/code/i);
    await type(/code/i, '000000');
    await submit();

    await waitFor(() => expect(results.length).toBe(1));
    if (results[0]!.kind === 'failed') throw results[0]!.error;
    await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('in:alice'));
    expect(document.querySelector('[data-kc-phase]')?.getAttribute('data-kc-phase')).toBe('finished');
    expect(transport.remaining).toBe(0);
  });
});

describe('registry <SignIn> heading', () => {
  it('shows "Sign in" by default and no heading for :title="null", in the card and bare', async () => {
    for (const [props, expected] of [[{}, defaultLoginStrings.signIn], [{ title: null }, null], [{ title: null, bare: true }, null]] as const) {
      const { kc } = replay(['NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri'], DEMO, { range: [1, 5] });
      renderWith(kc, () => h(SignIn, { links: false, parameters: IT_PARAMETERS, ...props }));
      await screen.findByLabelText(/username/i);
      const heading = document.querySelector('[data-slot="card-title"], h2');
      expect(heading?.textContent?.trim() ?? null).toBe(expected);
      cleanup();
    }
  });
});

describe('registry <Profile>', () => {
  it('shows the user profile, the refused field, then saves', async () => {
    const { kc, transport } = replay(['AccountIT.adaReadsHerProfileAndSavesIt'], DEMO);
    await signInAda(kc);
    const saved: unknown[] = [];
    renderWith(kc, () => h(Profile, { onSaved: (p: unknown) => saved.push(p) }));
    expect(((await screen.findByLabelText('Email')) as HTMLInputElement).value).toBe('ada@example.com');
    expect((screen.getByLabelText('Username') as HTMLInputElement).disabled).toBe(true);

    await type('Email', 'not-an-email');
    await click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Invalid email address.')).toBeTruthy();
    expect(screen.getByLabelText('Email').getAttribute('aria-invalid')).toBe('true');

    await type('Email', 'ada@example.com');
    await type('First name', 'Adeline');
    await click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByText('Saved.');
    expect((screen.getByLabelText('First name') as HTMLInputElement).value).toBe('Adeline');
    expect(saved).toHaveLength(1);
    expect(transport.remaining).toBe(0);
  });
});

describe('registry <Credentials>', () => {
  it('lists the credential types, renames and removes the authenticator app', async () => {
    const { kc, transport } = replay(['AccountIT.adaRenamesAndRemovesHerAuthenticatorApp'], DEMO);
    await signInAda(kc);
    let changed = 0;
    renderWith(kc, () => h(Credentials, { maxAuthAge: Number.POSITIVE_INFINITY, onChanged: () => (changed += 1) }));
    const otp = await waitFor(() => {
      const el = document.querySelector<HTMLElement>('[data-kc-credential-type="otp"]');
      if (el === null) throw new Error('no otp type');
      return el;
    });
    expect(within(otp).getByRole('heading').textContent).toBe('Authenticator application');

    await click(within(otp).getByRole('button', { name: 'Rename' }));
    fireEvent.input(otp.querySelector('input[name="label"]')!, { target: { value: 'Work phone' } });
    await nextTick();
    await click(within(otp).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(within(otp).getByText('Work phone')).toBeTruthy());

    await click(within(otp).getByRole('button', { name: 'Remove' }));
    await click(within(otp).getByRole('button', { name: 'Remove' }));
    await waitFor(() => expect(document.querySelector('[data-kc-credential-type="otp"] li')).toBeNull());
    expect(changed).toBe(2);
    expect(transport.remaining).toBe(0);
  });
});

describe('registry organization_select', () => {
  it('lists olga’s organizations as radios, one chosen, after username and password, without the account links', async () => {
    const { kc } = replay(['OrganizationIT.olgaPicksAnOrganization'], 'demo-native-org', { range: [1, 3], metadataFrom: ORG_METADATA });
    renderWith(kc, () => h(SignIn, { parameters: { scope: 'openid profile', deviceName: 'OrganizationIT', prompt: 'select_account' } }));
    await screen.findByLabelText(/username/i);
    expect(await screen.findByRole('button', { name: 'Forgot password?' })).toBeTruthy();
    await type(/username/i, 'olga');
    await submit();
    await screen.findByLabelText(/^password$/i);
    await type(/^password$/i, 'org-password');
    await submit();
    await screen.findByText('Choose an organization');
    const radios = [...document.querySelectorAll<HTMLInputElement>('form[data-kc-challenge="organization_select"] input[type=radio]')];
    expect(radios.map((r) => r.parentElement!.textContent!.trim()).sort()).toEqual(['Acme Inc.', 'Globex Corporation']);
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
    renderWith(kc, () => h(SignIn, { parameters: { scope: 'openid profile', deviceName: 'OrganizationIT', prompt: 'select_account' }, onResult: (r: LoginResult) => results.push(r) }));
    const attempt = async () => {
      await screen.findByLabelText(/username/i);
      await type(/username/i, 'otto');
      await submit();
      await screen.findByLabelText(/^password$/i);
      await type(/^password$/i, 'org-password');
      await submit();
    };
    await attempt();
    expect((await screen.findByRole('alert')).textContent!.trim()).toBe('The user is not a member of any organization');
    expect(screen.queryByRole('button', { name: 'Forgot password?' })).toBeNull();
    await click(screen.getByRole('button', { name: 'Try again' }));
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
    renderWith(kc, () => h(SignIn, { parameters: { scope: 'openid profile', deviceName: 'NativeAuthIT' } }));
    await screen.findByLabelText(/username/i);
    await type(/username/i, 'bob');
    await submit();
    await screen.findByLabelText(/^password$/i);
    expect(await screen.findByRole('button', { name: 'Forgot password?' })).toBeTruthy();

    await click(screen.getByRole('button', { name: 'Email me a sign-in link' }));
    expect(await screen.findByText('We can email a sign-in link to b***@example.com.')).toBeTruthy();
    await click(screen.getByRole('button', { name: 'Email me a link' }));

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
    renderWith(kc, () => h(SignIn, { parameters: { scope: 'openid profile', deviceName: 'NativeAuthIT' }, onResult: (r: LoginResult) => results.push(r) }));
    expect(await screen.findByText('Verifying you’re not a bot…')).toBeTruthy();
    expect(document.querySelector('[data-kc-challenge="captcha"]')?.getAttribute('data-kc-status')).toBe('verifying');
    await screen.findByLabelText(/username/i, undefined, { timeout: 10_000 });
    await type(/username/i, 'cora');
    await submit();
    await screen.findByLabelText(/^password$/i);
    await type(/^password$/i, 'captcha-password');
    await submit();
    await waitFor(() => expect(results.length).toBe(1));
    if (results[0]!.kind === 'failed') throw results[0]!.error;
    expect(transport.remaining).toBe(0);
  });
});

describe('registry resend countdown', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('counts down from the cooldown the server sent, not from when the screen mounted', async () => {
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
    const view = track(mount(OtpChallenge, { props: props(undefined), attachTo: document.body }));
    const button = (name: string) => screen.getByRole('button', { name }) as HTMLButtonElement;
    expect(button('Resend code')).toBeTruthy();
    vi.advanceTimersByTime(9_000);
    await view.setProps(props(Date.now() + 5_000));
    expect(button('Resend code in 5 s')).toBeTruthy();
    vi.advanceTimersByTime(1_000);
    await nextTick();
    expect(button('Resend code in 4 s')).toBeTruthy();
    vi.advanceTimersByTime(4_000);
    await nextTick();
    expect(button('Resend code').disabled).toBe(false);
  });
});

describe('registry account widget headings', () => {
  it('shows the default heading and none for :title="null"', async () => {
    const { kc } = replay(['AccountIT.adaReadsHerProfileAndSavesIt'], DEMO);
    await signInAda(kc);
    renderWith(kc, () => [h('div', { id: 'default' }, [h(Profile)]), h('div', { id: 'none' }, [h(Sessions, { title: null }), h(Profile, { title: null })])]);
    await screen.findAllByLabelText('Email');
    await flush();
    expect(within(document.getElementById('default')!).getByText(defaultLoginStrings.profileTitle)).toBeTruthy();
    expect(within(document.getElementById('none')!).queryByText(defaultLoginStrings.profileTitle)).toBeNull();
    expect(within(document.getElementById('none')!).queryByText(defaultLoginStrings.sessionsTitle)).toBeNull();
  });
});

describe('registry <StepUpDialog>', () => {
  it('asks for the step-up in a dialog, and settles the request as refused when the step-up fails', async () => {
    // A server that never answers.
    const kc = KeycloakWeb.configure({
      issuer: 'http://localhost:1/realms/demo',
      clientId: 'demo-web',
      transport: { send: () => new Promise(() => {}) },
      storage: new MemoryStore(),
      onWarning: () => {},
    });
    const setStepUpHandler = vi.spyOn(kc, 'setStepUpHandler');
    renderWith(kc, () => h(StepUpDialog, null, { default: () => [h('p', 'app')] }));
    await flush();
    expect(screen.getByText('app')).toBeTruthy();
    const handler = setStepUpHandler.mock.calls.at(-1)?.[0];
    if (handler === undefined) throw new Error('no step-up handler');

    const outcome = handler({ acrValues: 'gold', url: 'https://api.example.com/payments', method: 'POST' });
    await nextTick();
    const dialog = screen.getByRole('dialog');
    // The dialog's (screen-reader) title and the step-up's own heading.
    expect(within(dialog).getAllByText(defaultLoginStrings.confirmItsYou)).toHaveLength(2);
    expect(dialog.querySelector('[data-kc-phase]')).not.toBeNull();
    // Nobody is signed in here, so the step-up fails: the request is not retried and the dialog closes.
    await expect(outcome).resolves.toBe(false);
    await flush();
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});

describe('registry.json', () => {
  it('lists every file of the components, each in one item', () => {
    const registry = JSON.parse(readFileSync(resolve(import.meta.dirname, '../registry.json'), 'utf8')) as { items: { files: { path: string }[] }[] };
    const listed = registry.items.flatMap((item) => item.files.map((f) => f.path)).sort();
    const sources = ['keycloak-challenges', 'keycloak-sign-in', 'keycloak-account']
      .flatMap((dir) => readdirSync(resolve(import.meta.dirname, '../src/components', dir)).map((f) => `src/components/${dir}/${f}`))
      .sort();
    expect(listed).toEqual(sources);
  });
});
