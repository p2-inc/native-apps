import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { accessTokenClaims, keycloakMessage, defaultLoginStrings, LoginController, type KeycloakWeb } from '@p2-inc/keycloak-web';
import { Credentials, KeycloakProvider, OrganizationSwitcher, Profile, Sessions } from '../src';
import { DEMO, IT_PARAMETERS, replay } from '../../keycloak-web/test/support';

afterEach(cleanup);

/** ada signs in through the recorded username → password → TOTP exchanges. */
async function signIn(kc: KeycloakWeb) {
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
  expect(kc.credentialsManager().snapshot).toBeDefined();
  controller.dispose();
}

function type(name: string, value: string) {
  const input = document.querySelector<HTMLInputElement>(`[data-kc-widget] input[name="${name}"]`);
  if (input === null) throw new Error(`no input ${name}`);
  fireEvent.change(input, { target: { value } });
}

describe('<Profile>', () => {
  it('shows the user profile, the refused field, then saves', async () => {
    const { kc, transport } = replay(['AccountIT.adaReadsHerProfileAndSavesIt'], DEMO);
    await signIn(kc);
    render(
      <KeycloakProvider kc={kc}>
        <Profile />
      </KeycloakProvider>
    );
    // `${firstName}` labels resolve through the strings.
    expect(((await screen.findByLabelText('Email')) as HTMLInputElement).value).toBe('ada@example.com');
    expect((screen.getByLabelText('Username') as HTMLInputElement).disabled).toBe(true);
    expect(screen.getByLabelText('First name').getAttribute('autocomplete')).toBe('given-name');

    type('email', 'not-an-email');
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Save' })));
    expect(await screen.findByText('Invalid email address.')).toBeTruthy();

    type('email', 'ada@example.com');
    type('firstName', 'Adeline');
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Save' })));
    await screen.findByText('Saved.');
    expect((screen.getByLabelText('First name') as HTMLInputElement).value).toBe('Adeline');
    expect(transport.remaining).toBe(0);
  });
});

describe('<Credentials>', () => {
  it('lists the credential types, renames and removes the authenticator app', async () => {
    const { kc, transport } = replay(['AccountIT.adaRenamesAndRemovesHerAuthenticatorApp'], DEMO);
    await signIn(kc);
    render(
      <KeycloakProvider kc={kc}>
        {/* The recording's sign-in is older than any limit: skip the confirm-it's-you step here. */}
        <Credentials maxAuthAge={Number.POSITIVE_INFINITY} />
      </KeycloakProvider>
    );
    const otp = await waitFor(() => {
      const el = document.querySelector<HTMLElement>('[data-kc-credential-type="otp"]');
      if (el === null) throw new Error('no otp type');
      return el;
    });
    expect(within(otp).getByRole('heading').textContent).toBe('Authenticator application');
    const password = document.querySelector<HTMLElement>('[data-kc-credential-type="password"]')!;
    expect(within(password).getByRole('button', { name: 'Change' })).toBeTruthy();
    expect(within(password).queryByRole('button', { name: 'Remove' })).toBeNull();

    fireEvent.click(within(otp).getByRole('button', { name: 'Rename' }));
    type('label', 'Work phone');
    await act(async () => fireEvent.click(within(otp).getByRole('button', { name: 'Save' })));
    await waitFor(() => expect(within(otp).getByText('Work phone')).toBeTruthy());

    fireEvent.click(within(otp).getByRole('button', { name: 'Remove' }));
    expect(within(otp).getByText('Remove Work phone?')).toBeTruthy();
    await act(async () => fireEvent.click(within(otp).getByRole('button', { name: 'Remove' })));
    await waitFor(() => expect(transport.remaining).toBe(0));
    await waitFor(() => expect(within(otp).queryByText('Work phone')).toBeNull());
    // No authenticator app left: "Add" runs CONFIGURE_TOTP.
    expect(within(otp).getByRole('button', { name: 'Add' }).getAttribute('data-kc-action')).toBe('CONFIGURE_TOTP');
  });
});

describe('<Sessions>', () => {
  it('lists the sessions, signs out one, then every other one', async () => {
    const { kc, transport, transcripts } = replay(['AccountIT.adaSeesHerDevicesAndSignsOutTheOtherSession'], DEMO, { range: [11, 20] });
    const recordedDelete = transcripts[0]!.exchanges.find((e) => e.request.method === 'DELETE')!.request.path;
    const signedOut = recordedDelete.slice(recordedDelete.lastIndexOf('/') + 1);
    await signIn(kc);
    render(
      <KeycloakProvider kc={kc}>
        <Sessions />
      </KeycloakProvider>
    );
    await waitFor(() => expect(document.querySelectorAll('[data-kc-session]').length).toBe(3));
    expect(document.querySelector('[data-kc-current] [data-kc-part="badge"]')?.textContent).toBe('This device');
    const signOutButtons = screen.getAllByRole('button', { name: 'Sign out' });
    expect(signOutButtons.length).toBe(2);

    // Sign out the session the recording signed out first.
    const first = document.querySelector<HTMLElement>(`[data-kc-session="${signedOut}"]`)!;
    await act(async () => fireEvent.click(within(first).getByRole('button', { name: 'Sign out' })));
    await waitFor(() => expect(document.querySelectorAll('[data-kc-session]').length).toBe(2));

    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Sign out everywhere else' })));
    await waitFor(() => expect(document.querySelectorAll('[data-kc-session]').length).toBe(1));
    expect(screen.queryByRole('button', { name: 'Sign out everywhere else' })).toBeNull();
    expect(transport.remaining).toBe(0);
  });
});

describe('keycloakMessage', () => {
  it('resolves keys, fills parameters and reads unknown keys as words', () => {
    const s = defaultLoginStrings;
    expect(keycloakMessage(s, '${firstName}')).toBe('First name');
    expect(keycloakMessage(s, 'otp-display-name')).toBe('Authenticator application');
    expect(keycloakMessage(s, 'error-invalid-length', ['${username}', '3', '255'])).toBe('Length must be between 3 and 255.');
    expect(keycloakMessage(s, '${phoneNumber}')).toBe('Phone number');
    expect(keycloakMessage(s, 'Already written by the server.')).toBe('Already written by the server.');
  });
});

describe('<OrganizationSwitcher>', () => {
  it('lists olga’s organizations, switches the active one and refreshes the tokens', async () => {
    // The client revokes the token set the switch endpoint returns (not recorded in the transcript).
    const revoked: string[] = [];
    const { kc, transport, transcripts } = replay(['OrganizationIT.olgaSwitchesHerActiveOrganization'], 'demo-native-org', {
      intercept: (r) => {
        if (!r.url.endsWith('/protocol/openid-connect/revoke')) return undefined;
        revoked.push(r.body ?? '');
        return { status: 200, headers: {}, body: '' };
      },
    });
    const hint = transcripts[0]!.exchanges[0]!.request.form?.account_hint as string;
    const flow = await kc.authentication().startLogin({ scope: 'openid profile', deviceName: 'OrganizationIT', accountHint: hint });
    let step = await flow.start();
    if (step.kind !== 'challenges') throw new Error('expected username');
    step = await flow.respond({ kind: 'username', username: 'olga' }, step.challenges[0]!);
    if (step.kind !== 'challenges') throw new Error('expected password');
    step = await flow.respond({ kind: 'password', password: 'org-password' }, step.challenges[0]!);
    if (step.kind !== 'authorized') throw new Error(`expected authorized, got ${step.kind}`);
    await kc.credentialsManager().store(step.credentials);

    const switched: string[] = [];
    render(
      <KeycloakProvider kc={kc}>
        <OrganizationSwitcher onSwitched={(o) => switched.push(o.name)} />
      </KeycloakProvider>
    );
    const select = (await screen.findByLabelText('Active organization')) as HTMLSelectElement;
    await waitFor(() => expect(select.value).toBe(hint));
    expect([...select.options].map((o) => o.textContent).sort()).toEqual(['Acme Inc.', 'Globex Corporation']);
    const globex = [...select.options].find((o) => o.textContent === 'Globex Corporation')!.value;

    await act(async () => fireEvent.change(select, { target: { value: globex } }));
    await waitFor(() => expect(switched).toEqual(['globex']));
    await waitFor(() => expect(transport.remaining).toBe(0));
    await waitFor(() => expect(select.value).toBe(globex));
    expect((accessTokenClaims(kc.credentialsManager().snapshot!)?.active_organization as { name?: string }).name).toBe('globex');
    expect(revoked).toHaveLength(1);
  });
});

describe('account widget headings', () => {
  const heading = () => document.querySelector('[data-kc-part="title"]');

  it('shows the default heading, a custom one, and none for title={null} (as the Vue components do)', async () => {
    const { kc } = replay(['AccountIT.adaReadsHerProfileAndSavesIt'], DEMO);
    await signIn(kc);
    const { rerender } = render(
      <KeycloakProvider kc={kc}>
        <Profile />
      </KeycloakProvider>
    );
    await screen.findByLabelText('Email');
    expect(heading()?.textContent).toBe(defaultLoginStrings.profileTitle);
    rerender(
      <KeycloakProvider kc={kc}>
        <Profile title="About you" />
      </KeycloakProvider>
    );
    expect(heading()?.textContent).toBe('About you');
    rerender(
      <KeycloakProvider kc={kc}>
        <Profile title={null} />
      </KeycloakProvider>
    );
    expect(heading()).toBeNull();
  });

  it('hides the Credentials and Sessions headings for title={null}', async () => {
    const credentials = replay(['AccountIT.adaRenamesAndRemovesHerAuthenticatorApp'], DEMO);
    await signIn(credentials.kc);
    render(
      <KeycloakProvider kc={credentials.kc}>
        <Credentials title={null} maxAuthAge={Number.POSITIVE_INFINITY} />
      </KeycloakProvider>
    );
    await waitFor(() => expect(document.querySelector('[data-kc-credential-type="otp"]')).not.toBeNull());
    expect(heading()).toBeNull();
    cleanup();

    const sessions = replay(['AccountIT.adaSeesHerDevicesAndSignsOutTheOtherSession'], DEMO, { range: [11, 20] });
    await signIn(sessions.kc);
    render(
      <KeycloakProvider kc={sessions.kc}>
        <Sessions title={null} />
      </KeycloakProvider>
    );
    await waitFor(() => expect(document.querySelector('[data-kc-widget="sessions"] li')).not.toBeNull());
    expect(heading()).toBeNull();
  });
});
