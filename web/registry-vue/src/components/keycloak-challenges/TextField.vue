<script setup lang="ts">
import { useId, type HTMLAttributes } from 'vue';
import { cn } from 'cn';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';

// A label, an input and the field's error. Other attributes (type, autocomplete, disabled…) go to the input.
defineOptions({ inheritAttrs: false });

const props = defineProps<{
  label: string;
  name: string;
  error?: string | undefined;
  description?: string | undefined;
  /** Classes of the field around the label and the input. */
  class?: HTMLAttributes['class'];
  /** Classes of the input. */
  inputClass?: HTMLAttributes['class'];
}>();
const model = defineModel<string>({ default: '' });
const id = `kc-${useId()}-${props.name}`;
</script>

<template>
  <div :class="cn('grid gap-2', props.class)" :data-invalid="error ? '' : undefined">
    <Label :for="id">{{ label }}</Label>
    <Input
      :id="id"
      v-model="model"
      :name="name"
      :aria-invalid="error ? true : undefined"
      :aria-describedby="error ? `${id}-error` : undefined"
      :class="inputClass"
      v-bind="$attrs"
    />
    <p v-if="description" class="text-muted-foreground text-sm">{{ description }}</p>
    <p v-if="error" :id="`${id}-error`" role="alert" class="text-destructive text-sm">{{ error }}</p>
  </div>
</template>
