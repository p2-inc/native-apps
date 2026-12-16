/** @jsxImportSource vue */
import { fireEvent, screen, waitFor } from '@testing-library/dom';
import { afterEach, describe, expect, it } from 'vitest';
import { KeycloakWeb, MemoryStore } from '@p2-inc/keycloak-web';
import { SignIn, SignUp } from '../src';
import { DEMO, IT_PARAMETERS, MockTransport, exchange, loadTranscript, replay } from '../../keycloak-web/test/support';
import { Status, cleanup, flush, renderWith, submitForm, typeName } from './support';

afterEach(cleanup);

describe('<SignUp>', () => {
  it('renders the user-profile fields and shows field errors', async () => {
    const { kc, transport } = replay(['RegistrationIT.fieldErrorsComeBackOnTheRegistrationChallenge'], DEMO);
    renderWith(kc, () => <SignUp parameters={IT_PARAMETERS} />);
    await screen.findByLabelText('Email');
    expect(screen.getByRole('heading', { name: 'Create your account' })).toBeTruthy();
    expect(screen.getByLabelText('First name').getAttribute('autocomplete')).toBe('given-name');
    expect(screen.getByLabelText('Email').getAttribute('type')).toBe('email');
    typeName('username', 'bob');
    typeName('email', 'not-an-email');
    typeName('firstName', 'Rhea');
    typeName('lastName', 'Example');
    typeName('password', 'x');
    // The recorded attempt sent different passwords; type what the IT sent.
    typeName('password_confirm', 'y');
    // The submit button stays disabled while the passwords differ; submit the form directly, as the IT did.
    await submitForm();
    await screen.findByText('Username already exists.');
    expect(screen.getByText('Invalid email address.')).toBeTruthy();
    expect(transport.remaining).toBe(0);
  });

  it('creates the account and signs the user in', async () => {
    const { kc, transport } = replay(['RegistrationIT.rheaRegistersAndIsSignedIn'], DEMO, { range: [1, 3] });
    renderWith(kc, () => [<Status />, <SignUp parameters={IT_PARAMETERS} />]);
    await screen.findByLabelText('Username');
    typeName('username', 'rhea');
    typeName('email', 'rhea@example.com');
    typeName('firstName', 'Rhea');
    typeName('lastName', 'Example');
    typeName('password', 'rhea-password-1');
    typeName('password_confirm', 'rhea-password-1');
    await submitForm();
    await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('in:rhea'));
    expect(transport.remaining).toBe(0);
  });
});

describe('<SignIn> links', () => {
  it('offers "Create an account" and "Forgot password?" when the realm allows them, and switches in place', async () => {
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
    renderWith(kc, () => <SignIn parameters={IT_PARAMETERS} />);
    await screen.findByLabelText(/username/i);
    expect(await screen.findByRole('button', { name: 'Forgot password?' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Create an account' }));
    await flush();
    await screen.findByLabelText('Email');
    expect(screen.getByRole('heading', { name: 'Create your account' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Back to sign in' })).toBeTruthy();
    expect(transport.remaining).toBe(0);
  });
});
