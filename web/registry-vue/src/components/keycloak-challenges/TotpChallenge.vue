<script setup lang="ts">
import { ref } from 'vue';
import { challengeError } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import ChallengeForm from './ChallengeForm.vue';
import NativeSelect from './NativeSelect.vue';
import SubmitButton from './SubmitButton.vue';
import TextField from './TextField.vue';

const props = defineProps<ChallengeProps<'totp'>>();
const value = ref('');
// Only with a choice to make: one authenticator needs no credential_id.
const choice = props.challenge.params.credentials.length > 1;
const credentialId = ref(choice ? props.challenge.params.credentials[0]?.id : undefined);
</script>

<template>
  <ChallengeForm type="totp" @submit="submit({ kind: 'totp', code: value, ...(credentialId ? { credentialId } : {}) })">
    <p class="text-muted-foreground text-sm">{{ strings.enterTotp(challenge.params.digits) }}</p>
    <NativeSelect v-if="choice" v-model="credentialId" :aria-label="strings.authenticatorCode" :disabled="isSubmitting">
      <option v-for="c in challenge.params.credentials" :key="c.id" :value="c.id">{{ c.label }}</option>
    </NativeSelect>
    <TextField
      v-model="value"
      :label="challenge.label ?? strings.authenticatorCode"
      name="totp"
      inputmode="numeric"
      :maxlength="challenge.params.digits"
      autocomplete="one-time-code"
      input-class="tracking-widest"
      autofocus
      :disabled="isSubmitting"
      :error="challengeError(strings, challenge)"
    />
    <SubmitButton :busy="isSubmitting" :disabled="isSubmitting || value.length === 0">{{ strings.verify }}</SubmitButton>
  </ChallengeForm>
</template>
