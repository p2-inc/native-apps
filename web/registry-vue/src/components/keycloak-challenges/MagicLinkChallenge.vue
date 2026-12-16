<script setup lang="ts">
import { computed } from 'vue';
import { Loader2Icon, MailIcon } from '@lucide/vue';
import { challengeError } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { Button } from '@/components/ui/button';
import { useCountdown } from './useCountdown';

// Emailed sign-in link (keycloak-magic-link, spec/03 §4.21). The LoginController polls while it is pending.
const props = defineProps<ChallengeProps<'magic_link'>>();
const p = computed(() => props.challenge.params);
const wait = useCountdown(() => p.value.resendAllowedAt);
const destination = computed(() => p.value.emailMasked ?? props.strings.yourEmail);
</script>

<template>
  <div class="grid gap-4" data-kc-challenge="magic_link" :data-kc-status="p.isPending ? 'pending' : 'idle'">
    <div class="flex items-start gap-3">
      <MailIcon class="text-muted-foreground mt-0.5 size-5 shrink-0" />
      <p class="text-muted-foreground text-sm">{{ p.sent ? strings.magicLinkSent(destination) : strings.magicLinkCanSend(destination) }}</p>
    </div>
    <p v-if="p.isPending" class="text-muted-foreground flex items-center gap-2 text-sm" aria-live="polite">
      <Loader2Icon class="size-4 animate-spin" />
      {{ strings.magicLinkWaiting }}
    </p>
    <p v-if="challenge.error" role="alert" class="text-destructive text-sm">{{ challengeError(strings, challenge) }}</p>
    <Button type="button" :variant="p.isPending ? 'outline' : 'default'" class="w-full" :disabled="isSubmitting || wait > 0" @click="submit({ kind: 'magicLinkSend' })">
      {{ wait > 0 ? strings.sendAnotherLinkIn(wait) : p.isPending ? strings.sendAnotherLink : strings.sendLink }}
    </Button>
  </div>
</template>
