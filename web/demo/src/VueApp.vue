<script setup lang="ts">
import { ref } from 'vue';
import type { KeycloakWeb, LoginResult } from '@p2-inc/keycloak-web';
import { useKeycloak } from '@p2-inc/keycloak-web-vue';
import {
  Credentials,
  OrganizationSwitcher,
  Profile,
  RequiredAction,
  Sessions,
  SignIn,
  StepUpBoundary,
} from '@p2-inc/keycloak-web-vue-components';
import { urlLoginParameters } from './parameters';

const props = defineProps<{ kc: KeycloakWeb }>();
const { isAuthenticated, restoring, user, signOut } = useKeycloak();
const parameters = urlLoginParameters();
const message = ref<string>();
const changingPassword = ref(false);

// The demo realm's step-up API (docker compose): /transfer needs acr 2 and answers RFC 9470 otherwise.
const resourceServer = import.meta.env.VITE_RESOURCE_SERVER ?? 'http://localhost:8091';

async function transfer() {
  message.value = undefined;
  try {
    // kc.fetch adds the DPoP-bound token; on insufficient_user_authentication <StepUpBoundary>
    // asks for the missing factor, then this request is retried.
    const response = await props.kc.fetch(`${resourceServer}/transfer`);
    const body = (await response.json()) as { status?: string; acr?: string; error_description?: string };
    message.value = response.ok ? `Transfer ${body.status} at acr ${body.acr}.` : (body.error_description ?? `HTTP ${response.status}`);
  } catch (e) {
    message.value = String(e);
  }
}

function actionDone(result: LoginResult) {
  changingPassword.value = false;
  message.value = result.kind === 'authorized' ? `Action ${result.kcActionStatus ?? 'finished'}.` : `Action ${result.kind}.`;
}
</script>

<template>
  <StepUpBoundary>
    <main data-kc-theme="auto">
      <h1>Keycloak Vue components (@p2-inc/keycloak-web-vue-components)</h1>
      <p v-if="restoring" class="muted">Restoring your session…</p>
      <div v-else-if="!isAuthenticated" class="card">
        <SignIn title="Sign in to the demo" :parameters="parameters" />
        <p class="muted">Try alice / alice-password (TOTP), bob / bob-password, or carol, who must update her password.</p>
      </div>
      <template v-else>
        <div class="card">
          <div class="row">
            <span>Hello, {{ String(user?.name ?? user?.preferred_username ?? 'there') }}</span>
            <button type="button" @click="signOut()">Sign out</button>
          </div>
          <div class="row">
            <button type="button" @click="changingPassword = true">Change password</button>
            <button type="button" @click="transfer()">Transfer (needs level 2)</button>
          </div>
          <p v-if="message" class="muted">{{ message }}</p>
          <RequiredAction v-if="changingPassword" alias="UPDATE_PASSWORD" title="Change your password" @result="actionDone" />
        </div>
        <div class="card">
          <OrganizationSwitcher title="Organization" />
          <Profile />
        </div>
        <div class="card"><Credentials /></div>
        <div class="card"><Sessions /></div>
      </template>
    </main>
  </StepUpBoundary>
</template>
