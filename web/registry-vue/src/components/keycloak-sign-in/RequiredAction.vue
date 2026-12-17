<script setup lang="ts">
import type { LoginParameters, LoginResult } from '@p2-inc/keycloak-web';
import LoginCard from './LoginCard.vue';
import { cardProps, loginCardDefaults, withParameters, type LoginCardProps } from './types';

// An application-initiated action: `UPDATE_PASSWORD`, `VERIFY_EMAIL`, `webauthn-register-passwordless`…
// `@result` carries `kcActionStatus`.
const props = withDefaults(defineProps<LoginCardProps & { alias: string; parameters?: LoginParameters }>(), loginCardDefaults);
const emit = defineEmits<{ result: [result: LoginResult] }>();
</script>

<template>
  <LoginCard v-bind="cardProps(props)" :options="{ mode: { kind: 'requiredAction', alias, ...withParameters(parameters) } }" @result="(r) => emit('result', r)">
    <template v-if="$slots.footer" #footer="{ state }"><slot name="footer" :state="state" /></template>
  </LoginCard>
</template>
