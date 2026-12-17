<script setup lang="ts">
import { computed, ref } from 'vue';
import { challengeError } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { Button } from '@/components/ui/button';
import ChallengeForm from './ChallengeForm.vue';
import SubmitButton from './SubmitButton.vue';
import TextField from './TextField.vue';
import { useCountdown } from './useCountdown';

const props = defineProps<ChallengeProps<'otp'>>();
const value = ref('');
const p = computed(() => props.challenge.params);
const wait = useCountdown(() => p.value.resendAllowedAt);
const destination = computed(() => p.value.destinationMasked ?? (p.value.channel === 'sms' ? props.strings.yourPhone : props.strings.yourEmail));
</script>

<template>
  <ChallengeForm type="otp" @submit="p.sent ? submit({ kind: 'otp', code: value }) : submit({ kind: 'otpResend' })">
    <p class="text-muted-foreground text-sm">{{ p.sent ? strings.weSentCode(p.digits, destination) : strings.weCanSendCode(p.digits, destination) }}</p>
    <TextField
      v-if="p.sent"
      v-model="value"
      :label="challenge.label ?? (p.channel === 'sms' ? strings.textMessageCode : strings.emailCode)"
      name="otp"
      inputmode="numeric"
      :maxlength="p.digits"
      autocomplete="one-time-code"
      input-class="tracking-widest"
      autofocus
      :disabled="isSubmitting"
      :error="challengeError(strings, challenge)"
    />
    <template v-if="p.sent">
      <SubmitButton :busy="isSubmitting" :disabled="isSubmitting || value.length === 0">{{ strings.verify }}</SubmitButton>
      <Button type="button" variant="link" :disabled="isSubmitting || wait > 0" @click="submit({ kind: 'otpResend' })">
        {{ wait > 0 ? strings.resendCodeIn(wait) : strings.resendCode }}
      </Button>
    </template>
    <SubmitButton v-else :busy="isSubmitting" :disabled="isSubmitting || wait > 0">{{ strings.sendCode }}</SubmitButton>
  </ChallengeForm>
</template>
