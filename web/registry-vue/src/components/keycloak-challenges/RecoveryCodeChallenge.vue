<script setup lang="ts">
import { ref } from 'vue';
import { challengeError } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import ChallengeForm from './ChallengeForm.vue';
import SubmitButton from './SubmitButton.vue';
import TextField from './TextField.vue';

defineProps<ChallengeProps<'recovery_code'>>();
const value = ref('');
</script>

<template>
  <ChallengeForm type="recovery_code" @submit="submit({ kind: 'recoveryCode', code: value.trim() })">
    <p v-if="challenge.params.remaining !== undefined" class="text-muted-foreground text-sm">{{ strings.recoveryCodeLeft(challenge.params.remaining) }}</p>
    <TextField
      v-model="value"
      :label="challenge.label ?? strings.recoveryCode"
      name="recovery_code"
      autocomplete="one-time-code"
      autofocus
      :disabled="isSubmitting"
      :error="challengeError(strings, challenge)"
    />
    <SubmitButton :busy="isSubmitting" :disabled="isSubmitting || value.trim().length === 0">{{ strings.verify }}</SubmitButton>
  </ChallengeForm>
</template>
