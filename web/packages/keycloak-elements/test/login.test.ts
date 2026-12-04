import { findByLabelText, findByText, fireEvent, getByLabelText, waitFor } from '@testing-library/dom';
import { html } from 'lit';
import { afterEach, describe, expect, it } from 'vitest';
import { KeycloakWeb, MemoryStore, type LoginResult } from '@p2-inc/keycloak-web';
import { DEMO, DEMO_ALT, IT_PARAMETERS, MockTransport, exchange, loadTranscript, replay } from '../../keycloak-web/test/support';
import { KcSignIn, type ChallengeContext } from '../src';
import { button, input, mount, submitForm, type, useInstance } from './helpers';

afterEach(() => {
  document.body.innerHTML = '';
});

function signIn(): KcSignIn {
  const el = mount<KcSignIn>('<kc-sign-in no-links></kc-sign-in>');
  el.parameters = IT_PARAMETERS;
  return el;
}

describe('<kc-sign-in>', () => {
  it('walks username, password and TOTP and signs the user in', async () => {
    const { kc, transport } = replay(['NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri'], DEMO, {
      range: [1, 5],
    });
    useInstance(kc);
    const el = signIn();
    const results: LoginResult[] = [];
    el.addEventListener('kc-result', (e) => results.push((e as CustomEvent<LoginResult>).detail));

    const username = await findByLabelText(el, /username/i);
    expect(username.getAttribute('autocomplete')).toBe('username');
    // The default theme is on, and the inputs are in the document (no shadow root) for password managers.
    expect(el.shadowRoot).toBeNull();
    expect(el.querySelector('[data-kc-root]')?.getAttribute('data-kc-theme')).toBe('auto');
    await waitFor(() => expect(document.activeElement).toBe(username));
    type('username', 'alice');
    submitForm(el);

    const password = await findByLabelText(el, /^password$/i);
    expect(el.textContent).toContain('Signing in as Alice Example');
    expect(password.getAttribute('autocomplete')).toBe('current-password');
    expect(input('username', el).getAttribute('autocomplete')).toBe('username');
    type('password', 'alice-password');
    submitForm(el);

    const code = await findByLabelText(el, /code/i);
    expect(code.getAttribute('autocomplete')).toBe('one-time-code');
    type('totp', '000000');
    submitForm(el);

    await waitFor(() => expect(results.length).toBe(1));
    if (results[0]!.kind === 'failed') throw results[0]!.error;
    expect(kc.credentialsManager().snapshot).toBeDefined();
    await waitFor(() => expect(el.querySelector('[data-kc-root]')?.getAttribute('data-kc-phase')).toBe('finished'));
    expect(transport.remaining).toBe(0);
  });

  it('shows the server error on the challenge and keeps the form', async () => {
    const { kc } = replay(['NativeAuthIT.wrongPasswordRechallengesWithErrorDescriptorThenSucceeds'], DEMO);
    useInstance(kc);
    const el = signIn();
    await findByLabelText(el, /username/i);
    type('username', 'alice');
    submitForm(el);
    await findByLabelText(el, /^password$/i);
    type('password', 'wrong');
    submitForm(el);
    await waitFor(() => expect(getByLabelText(el, /^password$/i).getAttribute('aria-invalid')).toBe('true'));
    expect(el.querySelector('[data-kc-part="error"][role="alert"]')?.textContent).toBeTruthy();
  });

  it('lets an app replace one challenge template and lists the alternatives', async () => {
    const { kc } = replay(['NativeAuthIT.q2_alternativesAreOfferedTogetherAndEitherCanBeAnswered'], DEMO_ALT);
    useInstance(kc);
    const el = signIn();
    el.renderers = {
      password: (ctx: ChallengeContext<'password'>) => html`<p data-testid="custom">custom ${ctx.challenge.wireType}</p>`,
    };
    await findByLabelText(el, /username/i);
    type('username', 'alice');
    submitForm(el);
    await waitFor(() => expect(el.querySelector('[data-kc-part="alternatives"]')).not.toBeNull());
    const password = el.querySelector<HTMLButtonElement>('[data-kc-part="alternative"][data-kc-challenge="password"]');
    if (password) fireEvent.click(password);
    await waitFor(() => expect(el.querySelector('[data-testid="custom"]')?.textContent).toBe('custom password'));
  });

  it('offers "Create an account" and "Forgot password?" and switches in place', async () => {
    const metadata = exchange(loadTranscript('RegistrationIT.metadataAdvertisesRegistrationAndReset'), 1);
    const login = exchange(loadTranscript('NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri'), 1);
    const registration = exchange(loadTranscript('RegistrationIT.fieldErrorsComeBackOnTheRegistrationChallenge'), 1);
    const transport = new MockTransport([metadata, login, registration]);
    const kc = KeycloakWeb.configure({
      issuer: 'http://localhost:1/realms/demo',
      clientId: DEMO,
      transport,
      storage: new MemoryStore(),
      onWarning: () => {},
    });
    useInstance(kc);
    const el = mount<KcSignIn>('<kc-sign-in heading="Welcome back"></kc-sign-in>');
    el.parameters = IT_PARAMETERS;
    await findByLabelText(el, /username/i);
    expect(el.querySelector('[data-kc-part="title"]')?.textContent).toBe('Welcome back');
    await findByText(el, 'Forgot password?');
    fireEvent.click(button('Create an account', el));
    await findByLabelText(el, 'Email');
    expect(el.querySelector('[data-kc-part="title"]')?.textContent).toBe('Create your account');
    expect(button('Back to sign in', el)).toBeTruthy();
    expect(transport.remaining).toBe(0);
  });
});

describe('<kc-sign-up>', () => {
  it('creates the account and signs the user in', async () => {
    const { kc, transport } = replay(['RegistrationIT.rheaRegistersAndIsSignedIn'], DEMO, { range: [1, 3] });
    useInstance(kc);
    const el = mount('<kc-sign-up></kc-sign-up>');
    (el as KcSignIn).parameters = IT_PARAMETERS;
    const email = await findByLabelText(el, 'Email');
    expect(email.getAttribute('type')).toBe('email');
    expect(getByLabelText(el, 'First name').getAttribute('autocomplete')).toBe('given-name');
    type('username', 'rhea');
    type('email', 'rhea@example.com');
    type('firstName', 'Rhea');
    type('lastName', 'Example');
    type('password', 'rhea-password-1');
    type('password_confirm', 'rhea-password-1');
    await (el as KcSignIn).updateComplete;
    expect(button('Create an account', el).disabled).toBe(false);
    submitForm(el);
    await waitFor(() => expect(kc.credentialsManager().snapshot).toBeDefined());
    expect(transport.remaining).toBe(0);
  });

  it('shows the field errors under their fields', async () => {
    const { kc, transport } = replay(['RegistrationIT.fieldErrorsComeBackOnTheRegistrationChallenge'], DEMO);
    useInstance(kc);
    const el = mount('<kc-sign-up unstyled></kc-sign-up>');
    (el as KcSignIn).parameters = IT_PARAMETERS;
    await findByLabelText(el, 'Email');
    expect(el.querySelector('[data-kc-root]')?.hasAttribute('data-kc-theme')).toBe(false);
    type('username', 'bob');
    type('email', 'not-an-email');
    type('firstName', 'Rhea');
    type('lastName', 'Example');
    type('password', 'x');
    type('password_confirm', 'y');
    submitForm(el);
    await findByText(el, 'Username already exists.');
    expect(el.textContent).toContain('Invalid email address.');
    expect(transport.remaining).toBe(0);
  });
});

const ORG_METADATA = 'OrganizationIT.metadataAdvertisesOrganizationSelect';

describe('<kc-sign-in> organization_select', () => {
  it('lists olga’s organizations as radios with one chosen, without the account links', async () => {
    const { kc } = replay(['OrganizationIT.olgaPicksAnOrganization'], 'demo-native-org', { range: [1, 3], metadataFrom: ORG_METADATA });
    useInstance(kc);
    const el = mount<KcSignIn>('<kc-sign-in></kc-sign-in>');
    el.parameters = { scope: 'openid profile', deviceName: 'OrganizationIT', prompt: 'select_account' };
    await findByLabelText(el, /username/i);
    await findByText(el, 'Forgot password?');
    type('username', 'olga');
    submitForm(el);
    await findByLabelText(el, /^password$/i);
    type('password', 'org-password');
    submitForm(el);
    const globex = (await findByLabelText(el, 'Globex Corporation')) as HTMLInputElement;
    const acme = getByLabelText(el, 'Acme Inc.') as HTMLInputElement;
    expect([acme.checked, globex.checked].filter(Boolean)).toHaveLength(1);
    fireEvent.click(globex);
    fireEvent.change(globex);
    await waitFor(() => expect(globex.checked).toBe(true));
    expect(acme.checked).toBe(false);
    expect(button('Continue', el).disabled).toBe(false);
    expect(el.querySelector('[data-kc-part="links"]')).toBeNull();
  });

  it('shows why a login was refused and starts over with "Try again"', async () => {
    // otto has no organization: refused after his password. Recorded twice: the attempt and the retry.
    const { kc, transport } = replay(['OrganizationIT.ottoHasNoOrganization', 'OrganizationIT.ottoHasNoOrganization'], 'demo-native-org', {
      metadataFrom: ORG_METADATA,
    });
    useInstance(kc);
    const el = mount<KcSignIn>('<kc-sign-in></kc-sign-in>');
    el.parameters = { scope: 'openid profile', deviceName: 'OrganizationIT', prompt: 'select_account' };
    const results: LoginResult[] = [];
    el.addEventListener('kc-result', (e) => results.push((e as CustomEvent<LoginResult>).detail));
    const attempt = async () => {
      await findByLabelText(el, /username/i);
      type('username', 'otto');
      submitForm(el);
      await findByLabelText(el, /^password$/i);
      type('password', 'org-password');
      submitForm(el);
    };
    await attempt();
    await findByText(el, 'The user is not a member of any organization');
    expect(el.querySelector('[data-kc-part="message"][role="alert"]')?.textContent).toBe('The user is not a member of any organization');
    expect(el.querySelector('[data-kc-part="links"]')).toBeNull();
    button('Try again', el).click();
    await attempt();
    await waitFor(() => expect(results.map((r) => r.kind)).toEqual(['failed', 'failed']));
    expect(transport.remaining).toBe(0);
  });
});

describe('<kc-sign-in> magic_link', () => {
  it('sends bob a link and waits for it to be opened, without the account links', async () => {
    const { kc, transport } = replay(['MagicLinkIT.bobSignsInWithTheEmailedLink'], 'demo-native-magic-link', {
      range: [1, 3],
      metadataFrom: 'MagicLinkIT.metadataAdvertisesMagicLink',
    });
    useInstance(kc);
    const el = mount<KcSignIn>('<kc-sign-in></kc-sign-in>');
    el.parameters = { scope: 'openid profile', deviceName: 'NativeAuthIT' };
    await findByLabelText(el, /username/i);
    type('username', 'bob');
    submitForm(el);
    await findByLabelText(el, /^password$/i);
    await findByText(el, 'Forgot password?');
    button('Email me a sign-in link', el).click();
    await findByText(el, 'We can email a sign-in link to b***@example.com.');
    button('Email me a link', el).click();
    await findByText(el, 'Waiting for you to open the link…');
    expect(el.textContent).toContain('We emailed a sign-in link to b***@example.com.');
    expect(el.querySelector('[data-kc-challenge="magic_link"]')?.getAttribute('data-kc-status')).toBe('pending');
    expect(el.querySelector('[data-kc-part="links"]')).toBeNull();
    expect(transport.remaining).toBe(0);
  });
});

describe('<kc-sign-in> captcha', () => {
  it('solves the puzzle by itself, saying so, then signs cora in', async () => {
    const { kc, transport } = replay(['CaptchaIT.coraSolvesThePuzzleAndSignsIn'], 'demo-native-captcha', {
      metadataFrom: 'CaptchaIT.metadataAdvertisesCaptcha',
    });
    useInstance(kc);
    const results: LoginResult[] = [];
    const el = mount<KcSignIn>('<kc-sign-in></kc-sign-in>');
    el.parameters = { scope: 'openid profile', deviceName: 'NativeAuthIT' };
    el.addEventListener('kc-result', (e) => results.push((e as CustomEvent<LoginResult>).detail));
    await findByText(el, 'Verifying you’re not a bot…');
    expect(el.querySelector('[data-kc-challenge="captcha"]')?.getAttribute('data-kc-status')).toBe('verifying');
    await findByLabelText(el, /username/i, undefined, { timeout: 10_000 });
    type('username', 'cora');
    submitForm(el);
    await findByLabelText(el, /^password$/i);
    type('password', 'captcha-password');
    submitForm(el);
    await waitFor(() => expect(results.length).toBe(1));
    expect(results[0]?.kind).toBe('authorized');
    expect(transport.remaining).toBe(0);
  });
});
