<script setup lang="ts">
import { ref } from 'vue';
import { challengeError } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { Button } from '@/components/ui/button';
import ChallengeForm from './ChallengeForm.vue';
import SubmitButton from './SubmitButton.vue';
import TextField from './TextField.vue';

defineProps<ChallengeProps<'pin_setup'>>();
const value = ref('');
const confirm = ref('');
</script>

<template>
  <ChallengeForm type="pin_setup" @submit="submit({ kind: 'pinSetup', pin: value, confirm })">
    <p class="text-muted-foreground text-sm">{{ strings.pinChooseSubtitle(challenge.params.length) }}</p>
    <TextField
      v-model="value"
      :label="strings.pinChooseTitle"
      name="pin"
      type="password"
      inputmode="numeric"
      :maxlength="challenge.params.length"
      autocomplete="off"
      input-class="tracking-[0.5em]"
      autofocus
      :disabled="isSubmitting"
      :error="challengeError(strings, challenge)"
    />
    <TextField
      v-model="confirm"
      :label="strings.pinConfirm"
      name="pin_confirm"
      type="password"
      inputmode="numeric"
      :maxlength="challenge.params.length"
      autocomplete="off"
      input-class="tracking-[0.5em]"
      :disabled="isSubmitting"
    />
    <SubmitButton :busy="isSubmitting" :disabled="isSubmitting || value.length !== challenge.params.length || confirm.length !== challenge.params.length">
      {{ strings.continue }}
    </SubmitButton>
    <Button v-if="challenge.skippable" type="button" variant="outline" class="w-full" :disabled="isSubmitting" @click="submit({ kind: 'skip' })">
      {{ strings.notNow }}
    </Button>
  </ChallengeForm>
</template>
