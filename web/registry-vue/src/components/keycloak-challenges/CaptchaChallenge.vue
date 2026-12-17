<script setup lang="ts">
import { computed } from 'vue';
import { Loader2Icon, ShieldCheckIcon } from '@lucide/vue';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { Button } from '@/components/ui/button';
import UnsupportedChallenge from './UnsupportedChallenge.vue';

// The captcha (spec/03 §4.22): the controller solves the ALTCHA puzzle by itself and continues, so
// this only says what is happening; "Try again" solves it once more after `captcha_failed`.
const props = defineProps<ChallengeProps<'captcha'>>();
const busy = computed(() => props.verifying === true || props.isSubmitting);
</script>

<template>
  <UnsupportedChallenge v-if="!challenge.supported" v-bind="props" />
  <div v-else class="grid gap-4" data-kc-challenge="captcha" :data-kc-status="busy ? 'verifying' : 'idle'">
    <p v-if="busy" class="text-muted-foreground flex items-center justify-center gap-2 text-sm" role="status" aria-live="polite">
      <Loader2Icon class="size-4 animate-spin" />
      {{ strings.captchaVerifying }}
    </p>
    <Button v-else type="button" class="w-full" @click="controller.solveCaptcha(challenge)">
      <ShieldCheckIcon />
      {{ strings.retry }}
    </Button>
  </div>
</template>
