<script setup lang="ts">
import { Loader2Icon } from '@lucide/vue';
import { challengeError } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { Button } from '@/components/ui/button';

defineProps<ChallengeProps<'passkey'>>();
</script>

<template>
  <div class="grid gap-4" data-kc-challenge="passkey">
    <p class="text-muted-foreground text-sm">{{ challenge.label ?? strings.passkeyTitle }}</p>
    <p v-if="challenge.error" role="alert" class="text-destructive text-sm">{{ challengeError(strings, challenge) }}</p>
    <Button type="button" class="w-full" :disabled="isSubmitting || challenge.params === undefined" @click="controller.usePasskey(challenge)">
      <Loader2Icon v-if="isSubmitting" class="animate-spin" />
      {{ strings.continueWithPasskey }}
    </Button>
  </div>
</template>
