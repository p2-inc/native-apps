<script setup lang="ts">
import { computed, ref, useId } from 'vue';
import { attributeAutocomplete, attributeInputType, errorMessage } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { Label } from '@/components/ui/label';
import ChallengeForm from './ChallengeForm.vue';
import NativeSelect from './NativeSelect.vue';
import PasswordHints from './PasswordHints.vue';
import SubmitButton from './SubmitButton.vue';
import TextField from './TextField.vue';

// New-user registration: the realm's user-profile fields, then the password.
const props = defineProps<ChallengeProps<'registration'>>();
const p = computed(() => props.challenge.params);
const values = ref<Record<string, string>>(Object.fromEntries(props.challenge.params.attributes.map((a) => [a.name, a.defaultValue ?? ''])));
const password = ref('');
const confirm = ref('');
const selectId = `kc-${useId()}`;
const fieldError = (name: string) => p.value.fieldErrors[name]?.join(' ');
const missing = computed(() => p.value.attributes.some((a) => a.required && (values.value[a.name] ?? '').trim().length === 0));
const send = () =>
  props.submit({
    kind: 'registration',
    attributes: Object.fromEntries(Object.entries(values.value).map(([k, v]) => [k, v.trim()])),
    password: password.value,
    confirm: confirm.value,
  });
</script>

<template>
  <ChallengeForm type="registration" @submit="send">
    <p v-if="challenge.error && challenge.error.code !== 'invalid_profile'" role="alert" class="text-destructive text-sm">
      {{ errorMessage(strings, challenge.error.code, challenge.error.message) }}
    </p>
    <template v-for="(a, index) in p.attributes" :key="a.name">
      <div v-if="a.inputType === 'select' && a.options.length > 0" class="grid gap-2">
        <Label :for="`${selectId}-${a.name}`">{{ a.displayName }}</Label>
        <NativeSelect
          :id="`${selectId}-${a.name}`"
          v-model="values[a.name]"
          :name="a.name"
          :disabled="isSubmitting"
          :required="a.required"
          :aria-invalid="fieldError(a.name) ? true : undefined"
        >
          <option value="" />
          <option v-for="o in a.options" :key="o" :value="o">{{ o }}</option>
        </NativeSelect>
        <p v-if="fieldError(a.name)" role="alert" class="text-destructive text-sm">{{ fieldError(a.name) }}</p>
      </div>
      <TextField
        v-else
        :model-value="values[a.name] ?? ''"
        :label="a.displayName"
        :name="a.name"
        :type="attributeInputType(a.inputType, a.name)"
        :autocomplete="attributeAutocomplete(a.name) ?? 'off'"
        :autofocus="index === 0"
        :disabled="isSubmitting"
        :error="fieldError(a.name)"
        @update:model-value="(v) => (values[a.name] = v)"
      />
    </template>
    <PasswordHints :hints="p.passwordHints" />
    <TextField
      v-model="password"
      :label="strings.password"
      name="password"
      type="password"
      autocomplete="new-password"
      :disabled="isSubmitting"
      :error="fieldError('password')"
    />
    <TextField
      v-model="confirm"
      :label="strings.confirmPassword"
      name="password_confirm"
      type="password"
      autocomplete="new-password"
      :disabled="isSubmitting"
      :error="confirm.length > 0 && confirm !== password ? strings.passwordsDoNotMatch : fieldError('password_confirm')"
    />
    <SubmitButton :busy="isSubmitting" :disabled="isSubmitting || missing || password.length === 0 || confirm !== password">{{ strings.createAccount }}</SubmitButton>
  </ChallengeForm>
</template>
