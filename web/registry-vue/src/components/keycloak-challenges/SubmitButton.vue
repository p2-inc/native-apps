<script setup lang="ts">
import type { HTMLAttributes } from 'vue';
import { Loader2Icon } from '@lucide/vue';
import { cn } from 'cn';
import { Button } from '@/components/ui/button';

const props = defineProps<{ busy?: boolean; class?: HTMLAttributes['class'] }>();
</script>

<template>
  <Button type="submit" :class="cn('w-full', props.class)">
    <Loader2Icon v-if="busy" class="animate-spin" />
    <slot />
  </Button>
</template>
