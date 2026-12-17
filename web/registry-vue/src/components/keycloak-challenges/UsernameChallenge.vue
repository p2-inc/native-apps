<script setup lang="ts">
import { computed, ref } from 'vue';
import { challengeError, type ChallengeOf } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { Button } from '@/components/ui/button';
import ChallengeForm from './ChallengeForm.vue';
import SubmitButton from './SubmitButton.vue';
import TextField from './TextField.vue';

const props = defineProps<ChallengeProps<'username'>>();
const username = ref(props.challenge.params.hint ?? '');
const passkey = computed(() => props.challenges.find((c): c is ChallengeOf<'passkey'> => c.type === 'passkey' && c.params !== undefined));
</script>

<template>
  <ChallengeForm type="username" @submit="submit({ kind: 'username', username: username.trim() })">
    <!-- `webauthn` lets the browser offer passkeys in this field's autofill (conditional mediation). -->
    <TextField
      v-model="username"
      :label="challenge.label ?? (challenge.params.allowEmail ? strings.usernameOrEmail : strings.username)"
      name="username"
      :autocomplete="passkey?.params?.discoverable ? 'username webauthn' : 'username'"
      autofocus
      :disabled="isSubmitting"
      :error="challengeError(strings, challenge)"
    />
    <SubmitButton :busy="isSubmitting" :disabled="isSubmitting || username.trim().length === 0">{{ strings.continue }}</SubmitButton>
    <Button v-if="passkey" type="button" variant="outline" class="w-full" :disabled="isSubmitting" @click="controller.usePasskey(passkey)">
      {{ strings.continueWithPasskey }}
    </Button>
  </ChallengeForm>
</template>
