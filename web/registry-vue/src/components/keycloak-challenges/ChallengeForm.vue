<script setup lang="ts">
defineProps<{ type: string }>();
const emit = defineEmits<{ submit: [] }>();
</script>

<template>
  <form class="grid gap-4" :data-kc-challenge="type" novalidate @submit.prevent="emit('submit')">
    <slot />
  </form>
</template>
