<script setup lang="ts">
import { computed, ref } from 'vue';
import { challengeError } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { Button } from '@/components/ui/button';
import ChallengeForm from './ChallengeForm.vue';
import SubmitButton from './SubmitButton.vue';
import TextField from './TextField.vue';
import { useCountdown } from './useCountdown';

const props = defineProps<ChallengeProps<'verify_email'>>();
const value = ref('');
const p = computed(() => props.challenge.params);
const wait = useCountdown(() => p.value.resendAllowedAt);
</script>

<template>
  <ChallengeForm type="verify_email" @submit="p.sent ? submit({ kind: 'verifyEmail', code: value }) : submit({ kind: 'verifyEmailResend' })">
    <p class="text-muted-foreground text-sm">{{ p.sent ? strings.weSentEmailCode(p.digits, p.emailMasked ?? '') : strings.verifyEmail }}</p>
    <TextField
      v-if="p.sent"
      v-model="value"
      :label="strings.code"
      name="code"
      inputmode="numeric"
      :maxlength="p.digits"
      autocomplete="one-time-code"
      input-class="tracking-widest"
      autofocus
      :disabled="isSubmitting"
      :error="challengeError(strings, challenge)"
    />
    <SubmitButton v-if="p.sent" :busy="isSubmitting" :disabled="isSubmitting || value.length === 0">{{ strings.verify }}</SubmitButton>
    <SubmitButton v-else :busy="isSubmitting" :disabled="isSubmitting || wait > 0">{{ strings.sendCode }}</SubmitButton>
    <Button v-if="p.sent" type="button" variant="link" :disabled="isSubmitting || wait > 0" @click="submit({ kind: 'verifyEmailResend' })">
      {{ wait > 0 ? strings.resendCodeIn(wait) : strings.resendCode }}
    </Button>
    <Button v-if="challenge.skippable" type="button" variant="outline" class="w-full" :disabled="isSubmitting" @click="submit({ kind: 'skip' })">
      {{ strings.notNow }}
    </Button>
  </ChallengeForm>
</template>
