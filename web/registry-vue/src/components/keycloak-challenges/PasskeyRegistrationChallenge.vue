<script setup lang="ts">
import { ref } from 'vue';
import { challengeError } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { Button } from '@/components/ui/button';
import ChallengeForm from './ChallengeForm.vue';
import SubmitButton from './SubmitButton.vue';
import TextField from './TextField.vue';

defineProps<ChallengeProps<'passkey_registration'>>();
const label = ref('');
</script>

<template>
  <ChallengeForm type="passkey_registration" @submit="controller.registerPasskey(challenge, label.trim() || undefined)">
    <p class="text-muted-foreground text-sm">{{ challenge.label ?? strings.createAPasskey }}</p>
    <TextField v-model="label" :label="strings.passkeyName" name="label" :disabled="isSubmitting" :error="challengeError(strings, challenge)" />
    <SubmitButton :busy="isSubmitting" :disabled="isSubmitting || challenge.params === undefined">{{ strings.createPasskey }}</SubmitButton>
    <Button v-if="challenge.skippable" type="button" variant="outline" class="w-full" :disabled="isSubmitting" @click="submit({ kind: 'skip' })">
      {{ strings.notNow }}
    </Button>
  </ChallengeForm>
</template>
