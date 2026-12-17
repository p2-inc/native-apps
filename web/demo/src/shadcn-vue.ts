import { createApp } from 'vue';
import { KeycloakWeb } from '@p2-inc/keycloak-web';
import { createKeycloak } from '@p2-inc/keycloak-web-vue-components';
import App from './ShadcnVueApp.vue';
import './shadcn-vue.css';

// The same realm and client as the other pages; the components are the Vue registry's (../registry-vue).
const kc = KeycloakWeb.configure({
  issuer: import.meta.env.VITE_KEYCLOAK_ISSUER ?? 'http://localhost:8080/realms/demo',
  clientId: import.meta.env.VITE_KEYCLOAK_CLIENT_ID ?? 'demo-web',
});

createApp(App, { kc }).use(createKeycloak(kc)).mount('#app');
