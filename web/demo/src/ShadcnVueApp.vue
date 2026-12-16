<script setup lang="ts">
import { ref } from 'vue';
import { NativeAuthError, type KeycloakWeb } from '@p2-inc/keycloak-web';
import { useKeycloak } from '@p2-inc/keycloak-web-vue-components';
// The Vue registry's components, as `npx shadcn-vue add` installs them into an app.
import { Credentials, OrganizationSwitcher, Profile, Sessions } from '@/components/keycloak-account';
import { SignIn, StepUpDialog } from '@/components/keycloak-sign-in';
import { Button } from '@/components/ui/button';
import { urlLoginParameters } from './parameters';

const props = defineProps<{ kc: KeycloakWeb }>();
const { isAuthenticated, restoring, user, signOut } = useKeycloak();
const parameters = urlLoginParameters();
const message = ref<string>();
const resourceServer = import.meta.env.VITE_RESOURCE_SERVER ?? 'http://localhost:8091';

async function transfer() {
  message.value = undefined;
  try {
    // On insufficient_user_authentication, <StepUpDialog> asks for the stronger sign-in and this retries.
    const response = await props.kc.fetch(`${resourceServer}/transfer`);
    const body = (await response.json()) as { status?: string; acr?: string; error_description?: string };
    message.value = response.ok ? `Transfer ${body.status} at acr ${body.acr}.` : (body.error_description ?? `HTTP ${response.status}`);
  } catch (e) {
    message.value = NativeAuthError.from(e).errorDescription ?? String(e);
  }
}
</script>

<template>
  <StepUpDialog>
    <p v-if="restoring" class="text-muted-foreground p-8 text-sm">Restoring your session…</p>
    <main v-else-if="!isAuthenticated" class="flex min-h-svh flex-col items-center justify-center gap-4 p-4">
      <SignIn title="Sign in to Acme" :parameters="parameters" />
      <p class="text-muted-foreground max-w-sm text-center text-xs">
        Try <code>alice</code> / <code>alice-password</code> (TOTP), <code>bob</code> / <code>bob-password</code>, or <code>carol</code>, who must update her password.
      </p>
    </main>
    <div v-else class="min-h-svh">
      <header class="flex flex-wrap items-center gap-3 border-b px-6 py-3">
        <span class="font-semibold">Acme</span>
        <span class="text-muted-foreground text-sm">{{ String(user?.name ?? user?.preferred_username ?? '') }}</span>
        <div class="ml-auto flex items-center gap-2">
          <OrganizationSwitcher class="w-48" />
          <Button variant="outline" size="sm" @click="transfer()">Transfer (needs level 2)</Button>
          <Button variant="ghost" size="sm" @click="signOut()">Sign out</Button>
        </div>
      </header>
      <p v-if="message" class="text-muted-foreground px-6 pt-4 text-sm">{{ message }}</p>
      <main class="mx-auto grid max-w-5xl gap-6 p-6 md:grid-cols-2">
        <Profile />
        <div class="grid content-start gap-6">
          <Credentials />
          <Sessions />
        </div>
      </main>
    </div>
  </StepUpDialog>
</template>
