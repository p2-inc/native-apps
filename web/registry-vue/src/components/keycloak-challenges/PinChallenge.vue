<script setup lang="ts">
import { computed, ref } from 'vue';
import { challengeError, isChallengeLocked } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import ChallengeForm from './ChallengeForm.vue';
import SubmitButton from './SubmitButton.vue';
import TextField from './TextField.vue';

const props = defineProps<ChallengeProps<'pin'>>();
const value = ref('');
const locked = computed(() => isChallengeLocked(props.challenge));
</script>

<template>
  <ChallengeForm type="pin" @submit="submit({ kind: 'pin', pin: value })">
    <p class="text-muted-foreground text-sm">{{ strings.pinSubtitle(challenge.params.length) }}</p>
    <TextField
      v-model="value"
      :label="challenge.label ?? strings.pinTitle"
      name="pin"
      type="password"
      inputmode="numeric"
      :maxlength="challenge.params.length"
      autocomplete="off"
      input-class="tracking-[0.5em]"
      autofocus
      :disabled="isSubmitting || locked"
      :error="challengeError(strings, challenge)"
    />
    <SubmitButton :busy="isSubmitting" :disabled="isSubmitting || locked || value.length !== challenge.params.length">{{ strings.continue }}</SubmitButton>
  </ChallengeForm>
</template>
