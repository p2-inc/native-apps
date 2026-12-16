<script setup lang="ts">
import { computed } from 'vue';
import type { LoginParameters, LoginResult } from '@p2-inc/keycloak-web';
import { useKeycloak } from '@p2-inc/keycloak-web-vue';
import LoginCard from './LoginCard.vue';
import { cardProps, loginCardDefaults, withParameters, type LoginCardProps } from './types';

// New-user registration on its own: the realm's user profile and a password.
const props = withDefaults(defineProps<LoginCardProps & { parameters?: LoginParameters }>(), loginCardDefaults);
const emit = defineEmits<{ result: [result: LoginResult] }>();
const context = useKeycloak();
const title = computed(() => (props.title === undefined ? (props.strings?.signUpTitle ?? context.strings.signUpTitle) : props.title));
</script>

<template>
  <LoginCard v-bind="cardProps(props)" :title="title" :options="{ mode: { kind: 'registration', ...withParameters(parameters) } }" @result="(r) => emit('result', r)">
    <template v-if="$slots.footer" #footer="{ state }"><slot name="footer" :state="state" /></template>
  </LoginCard>
</template>
