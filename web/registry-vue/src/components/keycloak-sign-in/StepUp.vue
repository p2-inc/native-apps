<script setup lang="ts">
import { computed } from 'vue';
import type { LoginParameters, LoginResult } from '@p2-inc/keycloak-web';
import { useKeycloak } from '@p2-inc/keycloak-web-vue';
import LoginCard from './LoginCard.vue';
import { cardProps, loginCardDefaults, type LoginCardProps } from './types';

// A step-up in the current session: asks for what `acrValues` still needs, or everything again with `maxAge: 0`.
const props = withDefaults(defineProps<LoginCardProps & { acrValues?: string; maxAge?: number; parameters?: LoginParameters }>(), loginCardDefaults);
const emit = defineEmits<{ result: [result: LoginResult] }>();
const context = useKeycloak();
const title = computed(() => (props.title === undefined ? (props.strings?.confirmItsYou ?? context.strings.confirmItsYou) : props.title));
const parameters: LoginParameters = {
  ...props.parameters,
  ...(props.acrValues !== undefined && { acrValues: props.acrValues }),
  ...(props.maxAge !== undefined && { maxAge: props.maxAge }),
};
</script>

<template>
  <LoginCard v-bind="cardProps(props)" :title="title" :options="{ mode: { kind: 'stepUp', parameters } }" @result="(r) => emit('result', r)">
    <template v-if="$slots.footer" #footer="{ state }"><slot name="footer" :state="state" /></template>
  </LoginCard>
</template>
