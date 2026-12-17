<script setup lang="ts">
defineProps<{ hints: string[] }>();
</script>

<template>
  <ul v-if="hints.length > 0" class="text-muted-foreground list-disc space-y-1 pl-5 text-sm">
    <li v-for="h in hints" :key="h">{{ h }}</li>
  </ul>
</template>
