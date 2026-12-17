<script setup lang="ts">
import { computed, ref } from 'vue';
import { challengeError } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Label } from '@/components/ui/label';
import ChallengeForm from './ChallengeForm.vue';
import PasswordHints from './PasswordHints.vue';
import SubmitButton from './SubmitButton.vue';
import TextField from './TextField.vue';

const props = defineProps<ChallengeProps<'update_password'>>();
const password = ref('');
const confirm = ref('');
const offerLogout = props.challenge.params.logoutOtherSessions !== undefined;
const logoutOthers = ref(props.challenge.params.logoutOtherSessions ?? false);
const mismatch = computed(() => confirm.value.length > 0 && confirm.value !== password.value);
</script>

<template>
  <ChallengeForm
    type="update_password"
    @submit="submit({ kind: 'updatePassword', password, confirm, ...(offerLogout ? { logoutOtherSessions: logoutOthers } : {}) })"
  >
    <p class="text-muted-foreground text-sm">{{ challenge.label ?? strings.chooseNewPassword }}</p>
    <input type="text" name="username" autocomplete="username" :value="challenge.params.username ?? context.username ?? ''" readonly hidden />
    <PasswordHints :hints="challenge.params.hints" />
    <TextField
      v-model="password"
      :label="strings.newPassword"
      name="password"
      type="password"
      autocomplete="new-password"
      autofocus
      :disabled="isSubmitting"
      :error="challengeError(strings, challenge)"
    />
    <TextField
      v-model="confirm"
      :label="strings.confirmNewPassword"
      name="password_confirm"
      type="password"
      autocomplete="new-password"
      :disabled="isSubmitting"
      :error="mismatch ? strings.passwordsDoNotMatch : undefined"
    />
    <Label v-if="offerLogout" class="font-normal">
      <Checkbox :model-value="logoutOthers" :disabled="isSubmitting" @update:model-value="(checked) => (logoutOthers = checked === true)" />
      {{ strings.logoutOtherSessions }}
    </Label>
    <SubmitButton :busy="isSubmitting" :disabled="isSubmitting || password.length === 0 || mismatch || confirm.length === 0">{{ strings.updatePassword }}</SubmitButton>
    <Button v-if="challenge.skippable" type="button" variant="outline" class="w-full" :disabled="isSubmitting" @click="submit({ kind: 'skip' })">
      {{ strings.cancel }}
    </Button>
  </ChallengeForm>
</template>
