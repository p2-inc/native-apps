import { createApp } from 'vue';
import { KeycloakWeb } from '@p2-inc/keycloak-web';
import { injectTheme } from '@p2-inc/keycloak-elements';
import { createKeycloak } from '@p2-inc/keycloak-web-vue-components';
import App from './VueApp.vue';

// The same realm and client as the React demo (index.html). An app would link
// `@p2-inc/keycloak-elements/theme.css` instead; the demo builds the packages from source.
const kc = KeycloakWeb.configure({
  issuer: import.meta.env.VITE_KEYCLOAK_ISSUER ?? 'http://localhost:8080/realms/demo',
  clientId: import.meta.env.VITE_KEYCLOAK_CLIENT_ID ?? 'demo-web',
});
injectTheme();

if (import.meta.env.DEV) (window as unknown as { kc: KeycloakWeb }).kc = kc;

createApp(App, { kc }).use(createKeycloak(kc)).mount('#app');
