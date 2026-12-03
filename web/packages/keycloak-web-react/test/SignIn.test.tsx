import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { defaultLoginStrings, parseChallenge, type ChallengeAnswer, type ChallengeOf, type JsonValue, type LoginResult } from '@p2-inc/keycloak-web';
import { KeycloakProvider, OrganizationSelectChallenge, SignIn, useKeycloak, type ChallengeProps } from '../src';
import { DEMO, DEMO_ALT, IT_PARAMETERS, exchange, loadTranscript, replay } from '../../keycloak-web/test/support';

afterEach(cleanup);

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

describe('organization_select', () => {
  it('<SignIn> shows olga’s organizations with the first one chosen', async () => {
    const { kc } = replay(['OrganizationIT.olgaPicksAnOrganization'], 'demo-native-org', { range: [1, 3] });
    render(
      <KeycloakProvider kc={kc}>
        <SignIn links={false} parameters={{ scope: 'openid profile', deviceName: 'OrganizationIT', prompt: 'select_account' }} />
      </KeycloakProvider>
    );
    await screen.findByLabelText(/username/i);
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

describe('magic_link', () => {
  it('offers the link next to the password, sends it and waits for it to be opened', async () => {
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

    fireEvent.click(screen.getByRole('button', { name: 'Email me a sign-in link' }));
    expect(await screen.findByText('We can email a sign-in link to b***@example.com.')).toBeTruthy();
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Email me a link' })));

    expect(await screen.findByText(/We emailed a sign-in link to b\*\*\*@example\.com/)).toBeTruthy();
    expect(screen.getByText('Waiting for you to open the link…')).toBeTruthy();
    expect(document.querySelector('[data-kc-challenge="magic_link"]')?.getAttribute('data-kc-status')).toBe('pending');
    expect(transport.remaining).toBe(0);
  });
});
