<script setup lang="ts">
import { computed, useId } from 'vue';
import { attributeAutocomplete, attributeInputType, profileFieldKind, type ProfileAttributeMetadata } from '@p2-inc/keycloak-web';
import { NativeSelect, TextField } from '@/components/keycloak-challenges';
import { Checkbox } from '@/components/ui/checkbox';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';

const props = defineProps<{
  metadata: ProfileAttributeMetadata;
  label: string;
  values: string[];
  error?: string | undefined;
  disabled: boolean;
}>();
const emit = defineEmits<{ change: [values: string[]] }>();

const id = `kc-${useId()}-${props.metadata.name}`;
const m = computed(() => props.metadata);
const disabled = computed(() => props.disabled || m.value.readOnly);
const single = computed(() => props.values[0] ?? '');
const kind = computed(() => profileFieldKind(m.value));
const set = (v: string | number | undefined) => emit('change', v === '' || v === undefined ? [] : [String(v)]);
const toggle = (option: string, checked: boolean | 'indeterminate' | null) =>
  emit('change', checked === true ? [...props.values, option] : props.values.filter((v) => v !== option));
</script>

<template>
  <TextField
    v-if="kind === 'input'"
    :model-value="single"
    :label="label"
    :name="m.name"
    :type="attributeInputType(m.inputType, m.name)"
    :autocomplete="attributeAutocomplete(m.name)"
    :disabled="disabled"
    :error="error"
    @update:model-value="set"
  />
  <div v-else class="grid gap-2" :data-invalid="error ? '' : undefined">
    <fieldset v-if="kind === 'multiselect'" class="grid gap-2" :aria-invalid="error ? true : undefined">
      <legend class="mb-2 text-sm leading-none font-medium">{{ label }}</legend>
      <Label v-for="o in m.options" :key="o" class="font-normal">
        <Checkbox :model-value="values.includes(o)" :disabled="disabled" @update:model-value="(checked) => toggle(o, checked)" />
        {{ o }}
      </Label>
    </fieldset>
    <template v-else>
      <Label :for="id">{{ label }}</Label>
      <Textarea
        v-if="kind === 'textarea'"
        :id="id"
        :name="m.name"
        :model-value="single"
        :disabled="disabled"
        :aria-invalid="error ? true : undefined"
        @update:model-value="set"
      />
      <NativeSelect
        v-else
        :id="id"
        :name="m.name"
        :model-value="single"
        :disabled="disabled"
        :required="m.required"
        :aria-invalid="error ? true : undefined"
        @update:model-value="set"
      >
        <option v-if="!m.required" value="" />
        <option v-for="o in m.options" :key="o" :value="o">{{ o }}</option>
      </NativeSelect>
    </template>
    <p v-if="error" role="alert" class="text-destructive text-sm">{{ error }}</p>
  </div>
</template>
