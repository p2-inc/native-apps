# shadcn/ui registry

Styled, editable copies of the [`@p2-inc/keycloak-web-react`](../packages/keycloak-web-react) components for apps built with [shadcn/ui](https://ui.shadcn.com). `npx shadcn add` copies the source into your app, where it is yours to change; the flow logic stays in the package, so Keycloak can still change the login flow without a release of your app.

| Item | Installs | Components |
| --- | --- | --- |
| `keycloak-sign-in` | `components/keycloak-sign-in.tsx`, `components/keycloak-challenges.tsx` | `SignIn` (with sign-up and "forgot password" links), `SignUp`, `ResetPassword`, `StepUp`, `RequiredAction`, `StepUpDialog`, and one component per challenge type |
| `keycloak-account` | `components/keycloak-account.tsx` (and `keycloak-sign-in`) | `Profile`, `Credentials`, `Sessions`, `OrganizationSwitcher` |

```bash
npx shadcn@latest add https://raw.githubusercontent.com/p2-inc/native-apps/main/web/registry/public/r/keycloak-sign-in.json
npx shadcn@latest add https://raw.githubusercontent.com/p2-inc/native-apps/main/web/registry/public/r/keycloak-account.json
```

To pin a release, replace `main` in the URL with its tag. The items work with shadcn/ui on Base UI (the default) and on Radix; the React Aria base has a different component API and is not supported (use the unstyled components of `@p2-inc/keycloak-web-react` there).

```tsx
import { KeycloakWeb } from '@p2-inc/keycloak-web';
import { KeycloakProvider, useKeycloak } from '@p2-inc/keycloak-web-react';
import { Credentials, Profile, Sessions } from '@/components/keycloak-account';
import { SignIn, StepUpDialog } from '@/components/keycloak-sign-in';

const kc = KeycloakWeb.configure({ issuer: 'https://auth.example.com/realms/acme', clientId: 'acme-web' });

function App() {
  const { isAuthenticated, restoring } = useKeycloak();
  if (restoring) return null;
  return isAuthenticated ? <><Profile /><Credentials /><Sessions /></> : <SignIn title="Sign in to Acme" />;
}

<KeycloakProvider kc={kc}>
  <StepUpDialog>
    <App />
  </StepUpDialog>
</KeycloakProvider>;
```

Client settings, sign-up, step-up and tokens: [docs/web-integration.md](../../docs/web-integration.md). For Vue apps on shadcn-vue, the same components are in [the shadcn-vue registry](../registry-vue).

## Working on the registry

The sources are in `src/components/keycloak-*.tsx`, next to the shadcn/ui primitives they use (`src/components/ui`, the default style, for typechecking and tests). `registry.json` lists the items; `npm run build` writes `public/r`, which is committed and served from GitHub, and CI fails when it does not match the sources. `npm test` runs the components against the recorded Keycloak exchanges; `npm run dev --workspace keycloak-web-demo` serves them at http://localhost:5173/shadcn.html against the compose demo realm (with `VITE_KEYCLOAK_CLIENT_ID=demo-web-stepup`, "Transfer" exercises `StepUpDialog`).
