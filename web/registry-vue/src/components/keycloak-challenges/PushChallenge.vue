<script setup lang="ts">
import { computed } from 'vue';
import { Loader2Icon, SmartphoneIcon } from '@lucide/vue';
import { challengeError } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { Button } from '@/components/ui/button';
import { useCountdown } from './useCountdown';

const props = defineProps<ChallengeProps<'push'>>();
const p = computed(() => props.challenge.params);
const device = computed(() => p.value.devices[0] ?? 'your phone');
const wait = useCountdown(() => p.value.resendAllowedAt);
</script>

<template>
  <div class="grid gap-4" data-kc-challenge="push" :data-kc-status="p.status ?? (p.sent ? 'pending' : 'idle')">
    <div class="flex items-start gap-3">
      <SmartphoneIcon class="text-muted-foreground mt-0.5 size-5 shrink-0" />
      <p class="text-muted-foreground text-sm">{{ p.sent ? strings.pushSent(device) : strings.pushCanSend(device) }}</p>
    </div>
    <p v-if="p.isPending && p.userVerificationNumber" class="text-center text-4xl font-semibold tabular-nums" aria-live="polite">
      <span class="sr-only">{{ strings.pushChooseNumber(p.userVerificationNumber) }}</span>
      <span aria-hidden="true">{{ p.userVerificationNumber }}</span>
    </p>
    <p v-if="p.isPending" class="text-muted-foreground flex items-center gap-2 text-sm" aria-live="polite">
      <Loader2Icon class="size-4 animate-spin" />
      {{ strings.pushWaiting }}
    </p>
    <p v-if="challenge.error" role="alert" class="text-destructive text-sm">{{ challengeError(strings, challenge) }}</p>
    <Button type="button" :variant="p.isPending ? 'outline' : 'default'" class="w-full" :disabled="isSubmitting || wait > 0" @click="submit({ kind: 'pushResend' })">
      {{ wait > 0 ? strings.resendCodeIn(wait) : strings.sendRequest }}
    </Button>
  </div>
</template>
