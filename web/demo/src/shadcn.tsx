import { StrictMode, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { KeycloakWeb, NativeAuthError } from '@p2-inc/keycloak-web';
import { KeycloakProvider, useKeycloak } from '@p2-inc/keycloak-web-react';
// The registry's components, as `npx shadcn add` installs them into an app.
import { Credentials, OrganizationSwitcher, Profile, Sessions } from '@/components/keycloak-account';
import { SignIn, StepUpDialog } from '@/components/keycloak-sign-in';
import { Button } from '@/components/ui/button';
import { urlLoginParameters } from './parameters';
import './shadcn.css';

const kc = KeycloakWeb.configure({
  issuer: import.meta.env.VITE_KEYCLOAK_ISSUER ?? 'http://localhost:8080/realms/demo',
  clientId: import.meta.env.VITE_KEYCLOAK_CLIENT_ID ?? 'demo-web',
});
const resourceServer = import.meta.env.VITE_RESOURCE_SERVER ?? 'http://localhost:8091';

function Home() {
  const { isAuthenticated, restoring, user, signOut } = useKeycloak();
  const [message, setMessage] = useState<string>();
  if (restoring) return <p className="text-muted-foreground p-8 text-sm">Restoring your session…</p>;
  if (!isAuthenticated) {
    return (
      <main className="flex min-h-svh flex-col items-center justify-center gap-4 p-4">
        <SignIn title="Sign in to the demo" parameters={urlLoginParameters()} />
        <p className="text-muted-foreground max-w-sm text-center text-xs">
          Try <code>alice</code> / <code>alice-password</code> (TOTP), <code>bob</code> / <code>bob-password</code>, or <code>carol</code>, who must update her password.
        </p>
      </main>
    );
  }
  const transfer = async () => {
    setMessage(undefined);
    try {
      // On insufficient_user_authentication, <StepUpDialog> asks for the stronger sign-in and this retries.
      const response = await kc.fetch(`${resourceServer}/transfer`);
      const body = (await response.json()) as { status?: string; acr?: string; error_description?: string };
      setMessage(response.ok ? `Transfer ${body.status} at acr ${body.acr}.` : (body.error_description ?? `HTTP ${response.status}`));
    } catch (e) {
      setMessage(NativeAuthError.from(e).errorDescription ?? String(e));
    }
  };
  return (
    <div className="min-h-svh">
      <header className="flex flex-wrap items-center gap-3 border-b px-6 py-3">
        <span className="font-semibold">Acme</span>
        <span className="text-muted-foreground text-sm">{String(user?.name ?? user?.preferred_username ?? '')}</span>
        <div className="ml-auto flex items-center gap-2">
          <OrganizationSwitcher className="w-48" />
          <Button variant="outline" size="sm" onClick={() => void transfer()}>
            Transfer (needs level 2)
          </Button>
          <Button variant="ghost" size="sm" onClick={() => void signOut()}>
            Sign out
          </Button>
        </div>
      </header>
      {message && <p className="text-muted-foreground px-6 pt-4 text-sm">{message}</p>}
      <main className="mx-auto grid max-w-5xl gap-6 p-6 md:grid-cols-2">
        <Profile />
        <div className="grid content-start gap-6">
          <Credentials />
          <Sessions />
        </div>
      </main>
    </div>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <KeycloakProvider kc={kc}>
      <StepUpDialog>
        <Home />
      </StepUpDialog>
    </KeycloakProvider>
  </StrictMode>
);
