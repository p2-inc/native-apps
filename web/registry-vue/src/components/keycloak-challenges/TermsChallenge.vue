<script setup lang="ts">
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { Button } from '@/components/ui/button';

defineProps<ChallengeProps<'terms'>>();
</script>

<template>
  <div class="grid gap-4" data-kc-challenge="terms">
    <p class="text-muted-foreground text-sm">{{ challenge.label ?? strings.terms }}</p>
    <div v-if="challenge.params.text" class="bg-muted max-h-64 overflow-y-auto rounded-md p-3 text-sm whitespace-pre-wrap">{{ challenge.params.text }}</div>
    <a v-if="challenge.params.url" class="text-sm underline underline-offset-4" :href="challenge.params.url" target="_blank" rel="noreferrer">{{ strings.readFullTerms }}</a>
    <div class="grid grid-cols-2 gap-2">
      <Button type="button" variant="outline" :disabled="isSubmitting" @click="submit({ kind: 'terms', accepted: false })">{{ strings.decline }}</Button>
      <Button type="button" :disabled="isSubmitting" @click="submit({ kind: 'terms', accepted: true })">{{ strings.accept }}</Button>
    </div>
  </div>
</template>
