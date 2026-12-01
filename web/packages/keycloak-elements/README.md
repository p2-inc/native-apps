# @p2-inc/keycloak-elements

Web components for signing users in to Keycloak without a redirect, with a styled default, on [`@p2-inc/keycloak-web`](https://www.npmjs.com/package/@p2-inc/keycloak-web). They work in any framework or a plain page.

```html
<kc-signed-out><kc-sign-in></kc-sign-in></kc-signed-out>
<kc-signed-in><kc-profile></kc-profile><kc-credentials></kc-credentials><kc-sessions></kc-sessions></kc-signed-in>

<script type="module">
  import { configure } from '@p2-inc/keycloak-elements';
  configure({ issuer: 'https://auth.example.com/realms/acme', clientId: 'web' });
</script>
```

Without a build step, use `dist/keycloak-elements.iife.js` (the global `KeycloakElements`). The elements render in the light DOM so password managers and passkey autofill work. Theme them with `--kc-*` custom properties or the `data-kc-part` hooks, or set `unstyled`. Guide: [docs/web-integration.md](https://github.com/p2-inc/native-apps/blob/main/docs/web-integration.md#web-components). Apache-2.0.
