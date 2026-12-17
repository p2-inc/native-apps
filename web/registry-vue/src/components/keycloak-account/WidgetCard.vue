<script setup lang="ts">
import type { HTMLAttributes } from 'vue';
import { Loader2Icon } from '@lucide/vue';
import { describeError, type LoginStrings } from '@p2-inc/keycloak-web';
import { cn } from 'cn';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import ErrorAlert from './ErrorAlert.vue';

const props = defineProps<{
  widget: string;
  title: string | null;
  description?: string | undefined;
  class?: HTMLAttributes['class'];
  strings: LoginStrings;
  loading: boolean;
  error: unknown;
  reload: () => void;
}>();
</script>

<template>
  <Card :class="cn('w-full', props.class)" :data-kc-widget="widget" :aria-busy="loading">
    <CardHeader v-if="title !== null">
      <CardTitle>{{ title }}</CardTitle>
      <CardDescription v-if="description">{{ description }}</CardDescription>
    </CardHeader>
    <CardContent class="grid gap-4">
      <ErrorAlert v-if="error !== undefined">
        {{ describeError(strings, error) }}
        <template #action>
          <Button type="button" size="sm" variant="outline" @click="reload()">{{ strings.retry }}</Button>
        </template>
      </ErrorAlert>
      <p v-if="loading && error === undefined" class="text-muted-foreground flex items-center gap-2 text-sm" role="status">
        <Loader2Icon class="size-4 animate-spin" />
        {{ strings.loading }}
      </p>
      <slot />
    </CardContent>
  </Card>
</template>
