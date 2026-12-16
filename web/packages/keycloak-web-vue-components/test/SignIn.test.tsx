/** @jsxImportSource vue */
import { fireEvent, screen, waitFor } from '@testing-library/dom';
import { mount } from '@vue/test-utils';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { defineComponent, nextTick, type PropType } from 'vue';
import { defaultLoginStrings, parseChallenge, type ChallengeAnswer, type ChallengeOf, type JsonValue, type LoginResult } from '@p2-inc/keycloak-web';
import { CaptchaChallenge, OrganizationSelectChallenge, OtpChallenge, SignIn, challengePropNames, type ChallengeComponents, type ChallengeProps } from '../src';
import { DEMO, DEMO_ALT, IT_PARAMETERS, exchange, loadTranscript, replay } from '../../keycloak-web/test/support';
import { Status, cleanup, flush, renderWith, submitForm, track, type } from './support';

afterEach(cleanup);

const ORG_METADATA = 'OrganizationIT.metadataAdvertisesOrganizationSelect';

describe('<SignIn>', () => {
  it('walks username, password and TOTP and signs the user in', async () => {
    const { kc, transport } = replay(['NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri'], DEMO, {
      range: [1, 5],
    });
    const results: LoginResult[] = [];
    renderWith(kc, () => [<Status />, <SignIn parameters={IT_PARAMETERS} onResult={(r: LoginResult) => results.push(r)} />]);
    expect(screen.getByTestId('status').textContent).toBe('out');

    await screen.findByLabelText(/username/i);
    expect(screen.getByLabelText(/username/i).getAttribute('autocomplete')).toBe('username');
    type(/username/i, 'alice');
    await submitForm();

    await screen.findByLabelText(/^password$/i);
    expect(screen.getByText('Signing in as Alice Example')).toBeTruthy();
    expect(screen.getByLabelText(/^password$/i).getAttribute('autocomplete')).toBe('current-password');
    type(/^password$/i, 'alice-password');
    await submitForm();

    await screen.findByLabelText(/code/i);
    expect(screen.getByLabelText(/code/i).getAttribute('autocomplete')).toBe('one-time-code');
    type(/code/i, '000000');
    await submitForm();

    await waitFor(() => expect(results.length).toBe(1));
    if (results[0]!.kind === 'failed') throw results[0]!.error;
    await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('in:alice'));
    expect(document.querySelector('[data-kc-root]')?.getAttribute('data-kc-phase')).toBe('finished');
    expect(transport.remaining).toBe(0);
  });

  it('shows the server error on the challenge and keeps the form', async () => {
    const { kc } = replay(['NativeAuthIT.wrongPasswordRechallengesWithErrorDescriptorThenSucceeds'], DEMO);
    renderWith(kc, () => <SignIn parameters={IT_PARAMETERS} />);
    await screen.findByLabelText(/username/i);
    type(/username/i, 'alice');
    await submitForm();
    await screen.findByLabelText(/^password$/i);
    type(/^password$/i, 'wrong');
    await submitForm();
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toBeTruthy();
    expect(screen.getByLabelText(/^password$/i).getAttribute('aria-invalid')).toBe('true');
  });

  it('lets an app replace one challenge component and lists the alternatives', async () => {
    const { kc } = replay(['NativeAuthIT.q2_alternativesAreOfferedTogetherAndEitherCanBeAnswered'], DEMO_ALT);
    const MyPassword = defineComponent({
      props: { challenge: { type: Object as PropType<ChallengeOf<'password'>>, required: true } },
      setup: (props) => () => <p data-testid="custom">custom {props.challenge.wireType}</p>,
    });
    renderWith(kc, () => <SignIn parameters={IT_PARAMETERS} components={{ password: MyPassword }} />);
    await screen.findByLabelText(/username/i);
    type(/username/i, 'alice');
    await submitForm();
    // Whatever the first entry is, the set offers at least one other way in.
    await waitFor(() => expect(document.querySelector('[data-kc-part="alternatives"]')).not.toBeNull());
    const buttons = [...document.querySelectorAll<HTMLButtonElement>('[data-kc-part="alternative"]')];
    const password = buttons.find((b) => b.dataset.kcChallenge === 'password');
    if (password) {
      fireEvent.click(password);
      expect((await screen.findByTestId('custom')).textContent).toBe('custom password');
    } else {
      expect(screen.getByTestId('custom')).toBeTruthy();
    }
    // Only the declared prop reaches the component: no `controller`, `strings` or `submit` attributes on its root.
    expect(screen.getByTestId('custom').getAttributeNames().sort()).toEqual(['data-testid']);
  });

  it('takes a #challenge-<type> slot over the component, a #title slot and a default slot for the whole layout', async () => {
    const { kc } = replay(['NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri'], DEMO, { range: [1, 2] });
    const seen: string[] = [];
    renderWith(kc, () => (
      <SignIn parameters={IT_PARAMETERS} links={false}>
        {{
          title: () => <em>Welcome back</em>,
          'challenge-password': (props: ChallengeProps<'password'>) => {
            seen.push(props.challenge.type);
            return [<p data-testid="slot">slot {props.context.username}</p>];
          },
        }}
      </SignIn>
    ));
    await screen.findByLabelText(/username/i);
    expect(document.querySelector('[data-kc-part="title"] em')?.textContent).toBe('Welcome back');
    type(/username/i, 'alice');
    await submitForm();
    expect((await screen.findByTestId('slot')).textContent).toBe('slot alice');
    expect(seen.every((t) => t === 'password')).toBe(true);
    cleanup();

    const second = replay(['NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri'], DEMO, { range: [1, 1] });
    renderWith(second.kc, () => (
      <SignIn parameters={IT_PARAMETERS} links={false}>
        {{
          default: ({ state, challengeView, alternatives }: { state: { phase: { kind: string } }; challengeView: unknown; alternatives: unknown[] }) => [
            <section data-testid="custom-layout" data-phase={state.phase.kind} data-alternatives={alternatives.length}>
              {challengeView}
            </section>,
          ],
        }}
      </SignIn>
    ));
    await screen.findByLabelText(/username/i);
    const layout = screen.getByTestId('custom-layout');
    expect(layout.dataset.phase).toBe('challenges');
    expect(layout.querySelector('form[data-kc-challenge="username"]')).not.toBeNull();
    expect(document.querySelector('[data-kc-root]')).toBeNull();
  });

  it('hides the heading with title null and passes attributes to the root', async () => {
    const { kc } = replay(['NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri'], DEMO, { range: [1, 1] });
    renderWith(kc, () => <SignIn parameters={IT_PARAMETERS} title={null} class="mine" data-kc-theme="auto" />);
    await screen.findByLabelText(/username/i);
    const root = document.querySelector('[data-kc-root]')!;
    expect(root.classList.contains('mine')).toBe(true);
    expect(root.getAttribute('data-kc-theme')).toBe('auto');
    expect(root.querySelector('[data-kc-part="title"]')).toBeNull();
  });
});

describe('organization_select', () => {
  it('<SignIn> shows olga’s organizations with the first one chosen, without the account links', async () => {
    const { kc } = replay(['OrganizationIT.olgaPicksAnOrganization'], 'demo-native-org', { range: [1, 3], metadataFrom: ORG_METADATA });
    renderWith(kc, () => <SignIn parameters={{ scope: 'openid profile', deviceName: 'OrganizationIT', prompt: 'select_account' }} />);
    await screen.findByLabelText(/username/i);
    expect(await screen.findByRole('button', { name: 'Forgot password?' })).toBeTruthy();
    type(/username/i, 'olga');
    await submitForm();
    await screen.findByLabelText(/^password$/i);
    type(/^password$/i, 'org-password');
    await submitForm();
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
    renderWith(kc, () => (
      <SignIn parameters={{ scope: 'openid profile', deviceName: 'OrganizationIT', prompt: 'select_account' }} onResult={(r: LoginResult) => results.push(r)} />
    ));
    const attempt = async () => {
      await screen.findByLabelText(/username/i);
      type(/username/i, 'otto');
      await submitForm();
      await screen.findByLabelText(/^password$/i);
      type(/^password$/i, 'org-password');
      await submitForm();
    };
    await attempt();
    expect((await screen.findByRole('alert')).textContent).toBe('The user is not a member of any organization');
    expect(document.querySelector('[data-kc-root]')?.getAttribute('data-kc-phase')).toBe('finished');
    expect(document.querySelector('[data-kc-part="links"]')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    await flush();
    await attempt();
    await screen.findByRole('alert');
    expect(results.map((r) => r.kind)).toEqual(['failed', 'failed']);
    expect(transport.remaining).toBe(0);
  });

  it('<SignIn> shows the refusal of an account_hint outside the user’s organizations', async () => {
    const name = 'OrganizationIT.aHintOutsideTheUsersOrganizationsEndsTheLogin';
    const hint = loadTranscript(name).exchanges[0]!.request.form?.account_hint as string;
    const { kc, transport } = replay([name], 'demo-native-org');
    renderWith(kc, () => <SignIn links={false} parameters={{ scope: 'openid profile', deviceName: 'OrganizationIT', accountHint: hint }} />);
    await screen.findByLabelText(/username/i);
    type(/username/i, 'omar');
    await submitForm();
    await screen.findByLabelText(/^password$/i);
    type(/^password$/i, 'org-password');
    await submitForm();
    expect((await screen.findByRole('alert')).textContent).toBe("account_hint does not name one of the user's organizations");
    expect(screen.getByRole('button', { name: 'Try again' })).toBeTruthy();
    expect(transport.remaining).toBe(0);
  });

  it('the screen shows the server’s refusal and answers with the chosen id', async () => {
    const t = loadTranscript('OrganizationIT.olgaPicksAnOrganization');
    const challenge = parseChallenge((exchange(t, 5).response.json as { challenges: JsonValue[] }).challenges[0]!) as ChallengeOf<'organization_select'>;
    const answers: ChallengeAnswer[] = [];
    track(
      mount(OrganizationSelectChallenge, {
        attachTo: document.body,
        props: {
          challenge,
          challenges: [challenge],
          context: { stepUp: false, raw: {} },
          controller: undefined as never,
          strings: defaultLoginStrings,
          isSubmitting: false,
          submit: async (a: ChallengeAnswer) => void answers.push(a),
        },
      })
    );
    // The server's message wins over the default string, as for every challenge error.
    expect(screen.getByRole('alert').textContent).toBe("Not one of the user's organizations");
    const globex = challenge.params.organizations.find((o) => o.name === 'globex')!;
    fireEvent.click(screen.getByLabelText('Globex Corporation'));
    await nextTick();
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    expect(answers).toEqual([{ kind: 'organizationSelect', organizationId: globex.id }]);
  });
});

describe('magic_link', () => {
  it('offers the link next to the password, sends it and waits for it to be opened, without the account links', async () => {
    const { kc, transport } = replay(['MagicLinkIT.bobSignsInWithTheEmailedLink'], 'demo-native-magic-link', {
      range: [1, 3],
      metadataFrom: 'MagicLinkIT.metadataAdvertisesMagicLink',
    });
    renderWith(kc, () => <SignIn parameters={{ scope: 'openid profile', deviceName: 'NativeAuthIT' }} />);
    await screen.findByLabelText(/username/i);
    type(/username/i, 'bob');
    await submitForm();
    await screen.findByLabelText(/^password$/i);
    expect(await screen.findByRole('button', { name: 'Forgot password?' })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Email me a sign-in link' }));
    expect(await screen.findByText('We can email a sign-in link to b***@example.com.')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Email me a link' }));
    await flush();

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
    renderWith(kc, () => <SignIn parameters={{ scope: 'openid profile', deviceName: 'NativeAuthIT' }} onResult={(r: LoginResult) => results.push(r)} />);
    expect(await screen.findByText('Verifying you’re not a bot…')).toBeTruthy();
    expect(document.querySelector('[data-kc-challenge="captcha"]')?.getAttribute('data-kc-status')).toBe('verifying');
    await screen.findByLabelText(/username/i, undefined, { timeout: 10_000 });
    expect(screen.queryByText('Verifying you’re not a bot…')).toBeNull();
    type(/username/i, 'cora');
    await submitForm();
    await screen.findByLabelText(/^password$/i);
    type(/^password$/i, 'captcha-password');
    await submitForm();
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
    track(mount(CaptchaChallenge, { props, attachTo: document.body }));
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(solveCaptcha).toHaveBeenCalledWith(challenge);
  });
});

describe('resend countdown', () => {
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
    const view = track(mount(OtpChallenge, { props: props(undefined), attachTo: document.body }));
    expect(screen.getByRole('button', { name: 'Resend code' })).toBeTruthy();
    // The code screen has been up for a while when the user asks for another code.
    vi.advanceTimersByTime(9_000);
    await view.setProps(props(Date.now() + 5_000));
    expect(screen.getByRole('button', { name: 'Resend code in 5 s' })).toBeTruthy();
    vi.advanceTimersByTime(1_000);
    await nextTick();
    expect(screen.getByRole('button', { name: 'Resend code in 4 s' })).toBeTruthy();
    vi.advanceTimersByTime(4_000);
    await nextTick();
    expect((screen.getByRole('button', { name: 'Resend code' }) as HTMLButtonElement).disabled).toBe(false);
  });
});

describe('types', () => {
  it('requires a component for every challenge type, and takes a component declared with challengePropNames', () => {
    const MyPassword = defineComponent((props: ChallengeProps<'password'>) => () => <p>{props.challenge.wireType}</p>, { props: [...challengePropNames] });
    const partial: Partial<ChallengeComponents> = { password: MyPassword };
    // @ts-expect-error a map without `unknown` (and the rest) is not a ChallengeComponents
    const incomplete: ChallengeComponents = { password: MyPassword };
    expect(partial.password).toBe(MyPassword);
    expect(incomplete.password).toBe(MyPassword);
  });
});

describe('component types', () => {
  it('rejects a component for another challenge type', () => {
    const MyTotp = defineComponent({
      props: { challenge: { type: Object as PropType<ChallengeOf<'totp'>>, required: true } },
      setup: (props) => () => <p>{props.challenge.params.digits}</p>,
    });
    // @ts-expect-error a totp component is not a password component
    const wrong: Partial<ChallengeComponents> = { password: MyTotp };
    expect(wrong.password).toBe(MyTotp);
  });
});
