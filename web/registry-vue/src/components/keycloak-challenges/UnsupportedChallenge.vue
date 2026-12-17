<script setup lang="ts">
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { Button } from '@/components/ui/button';

// Challenge types the web cannot answer in place (push enrollment is for phones, `select`, unknown).
defineProps<ChallengeProps>();
</script>

<template>
  <div class="grid gap-4" :data-kc-challenge="challenge.wireType">
    <p class="text-muted-foreground text-sm">{{ strings.unsupported(challenge.wireType) }}</p>
    <Button v-if="challenge.skippable" type="button" variant="outline" class="w-full" :disabled="isSubmitting" @click="submit({ kind: 'skip' })">
      {{ strings.notNow }}
    </Button>
  </div>
</template>
