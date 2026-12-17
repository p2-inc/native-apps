<script setup lang="ts">
import { ref } from 'vue';
import { challengeError } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import ChallengeForm from './ChallengeForm.vue';
import SubmitButton from './SubmitButton.vue';
import TextField from './TextField.vue';

defineProps<ChallengeProps<'password'>>();
const password = ref('');
</script>

<template>
  <ChallengeForm type="password" @submit="submit({ kind: 'password', password })">
    <!-- A username field password managers can pair the password with. -->
    <input v-if="context.username" type="text" name="username" autocomplete="username" :value="context.username" readonly hidden />
    <TextField
      v-model="password"
      :label="challenge.label ?? strings.password"
      name="password"
      type="password"
      autocomplete="current-password"
      autofocus
      :disabled="isSubmitting"
      :error="challengeError(strings, challenge)"
    />
    <SubmitButton :busy="isSubmitting" :disabled="isSubmitting || password.length === 0">{{ strings.signIn }}</SubmitButton>
  </ChallengeForm>
</template>
