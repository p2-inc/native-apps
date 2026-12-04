import { StrictMode, useState, useSyncExternalStore } from 'react';
import { createRoot } from 'react-dom/client';
import { KeycloakWeb, NativeAuthError, type SsoCookieMode, type SsoCookieResult } from '@p2-inc/keycloak-web';
import {
  Credentials,
  KeycloakProvider,
  OrganizationSwitcher,
  Profile,
  RequiredAction,
  Sessions,
  SignIn,
  StepUp,
  StepUpBoundary,
  useKeycloak,
} from '@p2-inc/keycloak-web-react';
import { urlLoginParameters } from './parameters';
import './styles.css';

// The SSO cookie session (spec/22 §6) is a toggle at the bottom of the page, kept in localStorage so
// it survives the navigation through Keycloak: `fetch`, `redirect` or `popup` use the `demo-web-sso`
// client, whose native-auth.web-sso-cookie is on.
const SSO_KEY = 'keycloak-web-demo:sso-cookie';
function storedSsoMode(): SsoCookieMode {
  try {
    const value = localStorage.getItem(SSO_KEY);
    return value === 'fetch' || value === 'redirect' || value === 'popup' ? value : 'off';
  } catch {
    return 'off';
  }
}
const ssoCookie = storedSsoMode();
const issuer = import.meta.env.VITE_KEYCLOAK_ISSUER ?? 'http://localhost:8080/realms/demo';

// The demo realm (keycloak-native-auth/demo): `docker compose up` serves it on :8080, with the
// `demo-web` client (and `demo-web-sso`) allowing this page's origin.
// The last SSO cookie outcome (`onSsoCookie`), shown under the buttons.
let ssoOutcome: SsoCookieResult | undefined;
const ssoListeners = new Set<() => void>();
function setSsoOutcome(result: SsoCookieResult) {
  ssoOutcome = result;
  for (const l of ssoListeners) l();
}
function useSsoOutcome(): SsoCookieResult | undefined {
  return useSyncExternalStore(
    (l) => (ssoListeners.add(l), () => ssoListeners.delete(l)),
    () => ssoOutcome
  );
}

const kc = KeycloakWeb.configure({
  issuer,
  clientId: ssoCookie !== 'off' ? 'demo-web-sso' : (import.meta.env.VITE_KEYCLOAK_CLIENT_ID ?? 'demo-web'),
  ssoCookie,
  onSsoCookie: setSsoOutcome,
});

// For poking at the SDK from the console during development.
if (import.meta.env.DEV) (window as unknown as { kc: KeycloakWeb }).kc = kc;

// The demo realm's step-up API (docker compose): /transfer needs acr 2 and answers RFC 9470 otherwise.
const resourceServer = import.meta.env.VITE_RESOURCE_SERVER ?? 'http://localhost:8091';

type Panel = { kind: 'none' } | { kind: 'action'; alias: string; title: string } | { kind: 'stepUp' };

function Home() {
  const { isAuthenticated, restoring, user, signOut, credentials } = useKeycloak();
  const [panel, setPanel] = useState<Panel>({ kind: 'none' });
  const [message, setMessage] = useState<string>();
  const sso = useSsoOutcome();

  if (restoring) return <p className="muted">Restoring your session…</p>;
  if (!isAuthenticated) {
    return (
      <section className="card">
        <SignIn title="Sign in to the demo" parameters={urlLoginParameters()} />
        <p className="muted small">
          Try <code>alice</code> / <code>alice-password</code> (TOTP), <code>bob</code> / <code>bob-password</code>, or{' '}
          <code>carol</code>, who must update her password.
        </p>
      </section>
    );
  }

  const addPasskey = async () => {
    setMessage(undefined);
    try {
      const passkey = await kc.registerNewPasskey('This browser');
      setMessage(`Passkey ${passkey.label ?? ''} added.`);
    } catch (e) {
      const error = NativeAuthError.from(e);
      if (error.code === 'insufficient_authorization') {
        // The login is older than the realm allows for adding a passkey: confirm it's you first.
        setPanel({ kind: 'stepUp' });
        setMessage('Confirm it is you, then add the passkey again.');
      } else if (error.code !== 'passkey_cancelled') {
        setMessage(error.errorDescription ?? error.code);
      }
    }
  };

  const transfer = async () => {
    setMessage(undefined);
    try {
      // kc.fetch adds the DPoP-bound token; on insufficient_user_authentication the
      // <StepUpBoundary> asks for the missing factor, then this request is retried.
      const response = await kc.fetch(`${resourceServer}/transfer`);
      const body = (await response.json()) as { status?: string; acr?: string; error_description?: string };
      setMessage(response.ok ? `Transfer ${body.status} at acr ${body.acr}.` : (body.error_description ?? `HTTP ${response.status}`));
    } catch (e) {
      setMessage(NativeAuthError.from(e).errorDescription ?? String(e));
    }
  };

  return (
    <section className="card">
      <h2>Hello, {String(user?.name ?? user?.preferred_username ?? 'there')}</h2>
      <dl className="facts">
        <dt>Token type</dt>
        <dd>{credentials?.tokenType}</dd>
        <dt>Expires</dt>
        <dd>{credentials ? new Date(credentials.expiresAt).toLocaleTimeString() : ''}</dd>
      </dl>
      <div className="actions">
        <button onClick={() => setPanel({ kind: 'action', alias: 'UPDATE_PASSWORD', title: 'Change your password' })}>
          Change password
        </button>
        <button onClick={() => void addPasskey()}>Add a passkey</button>
        <button onClick={() => setPanel({ kind: 'stepUp' })}>Confirm it's you</button>
        <button onClick={() => void transfer()}>Transfer (needs level 2)</button>
        {ssoCookie !== 'off' && (
          <>
            <button
              onClick={() =>
                void kc
                  .setSsoCookie({ mode: 'popup' })
                  .then((r) => r.status === 'set' && setMessage('Keycloak now knows this browser: open the account console.'))
              }
            >
              Sign in the browser too
            </button>
            <a className="button" href={`${issuer}/account`} target="_blank" rel="noreferrer">
              Account console
            </a>
          </>
        )}
        <button className="ghost" onClick={() => void signOut()}>
          Sign out
        </button>
      </div>
      {sso && (
        <p className="muted small" id="sso-cookie-outcome" data-status={sso.status} data-reason={sso.status === 'refused' ? sso.reason : ''}>
          SSO cookie ({sso.mode}): {sso.status}
          {sso.status === 'refused' && ` (${sso.reason})`}
          {sso.status === 'refused' &&
            sso.reason === 'cross_site_blocked' &&
            ': Keycloak is on another site than this app. A custom domain on the app’s domain fixes it; “Sign in the browser too” works now.'}
        </p>
      )}
      {message && <p className="notice">{message}</p>}
      {panel.kind === 'action' && (
        <div className="panel">
          <RequiredAction
            alias={panel.alias}
            title={panel.title}
            onResult={(r) => {
              setPanel({ kind: 'none' });
              setMessage(r.kind === 'authorized' ? `Action ${r.kcActionStatus ?? 'finished'}.` : `Action ${r.kind}.`);
            }}
          />
        </div>
      )}
      {panel.kind === 'stepUp' && (
        <div className="panel">
          <StepUp
            maxAge={0}
            title="Confirm it's you"
            onResult={(r) => {
              setPanel({ kind: 'none' });
              setMessage(r.kind === 'authorized' ? 'Confirmed.' : `Step-up ${r.kind}.`);
            }}
          />
        </div>
      )}
    </section>
  );
}

/** Switches the SSO cookie session (spec/22 §6): another client, so the page reloads signed out. */
function SsoToggle() {
  const choose = (mode: SsoCookieMode) => {
    try {
      localStorage.setItem(SSO_KEY, mode);
    } catch {
      // The demo then stays as it is.
    }
    location.reload();
  };
  return (
    <section className="card">
      <label className="small">
        Keycloak browser session (SSO cookie, spec/22 §6){' '}
        <select value={ssoCookie} onChange={(e) => choose(e.target.value as SsoCookieMode)}>
          <option value="off">off (demo-web)</option>
          <option value="fetch">after sign-in, in the background (demo-web-sso, recommended)</option>
          <option value="redirect">after sign-in, through a redirect (demo-web-sso)</option>
          <option value="popup">after sign-in, in a popup (demo-web-sso)</option>
        </select>
      </label>
    </section>
  );
}

/** The account widgets (spec/22 phase 4); each renders nothing while signed out. */
function Account() {
  return (
    <>
      <section className="card">
        <OrganizationSwitcher title="Organization" />
        <Profile />
      </section>
      <section className="card">
        <Credentials />
      </section>
      <section className="card">
        <Sessions />
      </section>
    </>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <KeycloakProvider kc={kc}>
      <StepUpBoundary>
        <main>
          <h1>Keycloak web SDK</h1>
          <Home />
          <Account />
          <SsoToggle />
        </main>
      </StepUpBoundary>
    </KeycloakProvider>
  </StrictMode>
);
