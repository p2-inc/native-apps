<script setup lang="ts">
import { useAttrs, type HTMLAttributes } from 'vue';
import { cn } from 'cn';

// A native `<select>` that looks like `<Input>`: autofill and mobile pickers keep working.
const props = defineProps<{ class?: HTMLAttributes['class'] }>();
const model = defineModel<string>();
const attrs = useAttrs();
</script>

<template>
  <select
    v-model="model"
    :class="
      cn(
        'border-input dark:bg-input/30 h-9 w-full min-w-0 rounded-md border bg-transparent px-3 py-1 text-base shadow-xs outline-none md:text-sm',
        'focus-visible:border-ring focus-visible:ring-ring/50 focus-visible:ring-[3px] disabled:cursor-not-allowed disabled:opacity-50',
        'aria-invalid:border-destructive aria-invalid:ring-destructive/20 dark:aria-invalid:ring-destructive/40',
        attrs.multiple !== undefined && attrs.multiple !== false && 'h-auto py-2',
        props.class,
      )
    "
  >
    <slot />
  </select>
</template>
