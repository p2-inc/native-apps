<script setup lang="ts">
import { CircleAlertIcon } from '@lucide/vue';
import { Alert, AlertDescription } from '@/components/ui/alert';
</script>

<template>
  <Alert variant="destructive">
    <CircleAlertIcon />
    <AlertDescription class="flex flex-wrap items-center justify-between gap-2">
      <span><slot /></span>
      <slot name="action" />
    </AlertDescription>
  </Alert>
</template>
