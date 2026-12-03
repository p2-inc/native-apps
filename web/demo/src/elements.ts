import { configure, type KcSignIn } from '@p2-inc/keycloak-elements';
import { idTokenClaims } from '@p2-inc/keycloak-web';
import { urlLoginParameters } from './parameters';

// The same realm and client as the React demo (index.html); every <kc-*> element on the page uses it.
const kc = configure({
  issuer: import.meta.env.VITE_KEYCLOAK_ISSUER ?? 'http://localhost:8080/realms/demo',
  clientId: import.meta.env.VITE_KEYCLOAK_CLIENT_ID ?? 'demo-web',
});

// `?prompt=select_account` / `?account_hint=<organization id>` on the URL reach the sign-in.
const parameters = urlLoginParameters();
if (parameters !== undefined) for (const el of document.querySelectorAll<KcSignIn>('kc-sign-in')) el.parameters = parameters;

if (import.meta.env.DEV) (window as unknown as { kc: typeof kc }).kc = kc;

const hello = document.getElementById('hello')!;
const manager = kc.credentialsManager();
const greet = () => {
  const credentials = manager.snapshot;
  const user = credentials === undefined ? undefined : idTokenClaims(credentials);
  hello.textContent = `Hello, ${String(user?.name ?? user?.preferred_username ?? 'there')}`;
};
manager.subscribe(greet);
greet();
document.getElementById('sign-out')!.addEventListener('click', () => void kc.signOut());
