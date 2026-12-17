<script setup lang="ts">
import { computed, ref } from 'vue';
import { showsAccountLinks, type LoginParameters, type LoginResult, type LoginStrings } from '@p2-inc/keycloak-web';
import { useKeycloak } from '@p2-inc/keycloak-web-vue';
import { useFlowsSupported } from '@p2-inc/keycloak-web-vue-components';
import { Button } from '@/components/ui/button';
import LoginCard from './LoginCard.vue';
import { cardProps, loginCardDefaults, withParameters, type LoginCardProps } from './types';

// The sign-in card. With `links`, it switches to sign-up and "forgot password" in place.
const props = withDefaults(
  defineProps<
    LoginCardProps & {
      parameters?: LoginParameters;
      /** Offer "Create an account" and "Forgot password?" when the realm allows them. Default `true`. */
      links?: boolean;
    }
  >(),
  { ...loginCardDefaults, links: true }
);
const emit = defineEmits<{ result: [result: LoginResult] }>();

const flows = useFlowsSupported();
const context = useKeycloak();
const strings = computed<LoginStrings>(() => ({ ...context.strings, ...props.strings }));
const mode = ref<'login' | 'registration' | 'resetPassword'>('login');
const title = computed(() =>
  mode.value === 'registration' ? strings.value.signUpTitle : mode.value === 'resetPassword' ? strings.value.resetPasswordTitle : props.title
);
</script>

<template>
  <LoginCard
    :key="mode"
    v-bind="cardProps(props)"
    :title="title"
    :show-cancel="false"
    :options="{ mode: { kind: mode, ...withParameters(parameters) } }"
    @result="(r) => emit('result', r)"
  >
    <!-- On the screens that identify the user; not while choosing an organization or waiting for a link. -->
    <template #footer="{ state }">
      <div v-if="links && (mode !== 'login' || showsAccountLinks(state.phase))" class="text-muted-foreground flex w-full flex-wrap justify-between gap-2 text-sm">
        <Button v-if="mode === 'login' && flows.includes('reset_credentials')" type="button" variant="link" size="sm" class="h-auto p-0" @click="mode = 'resetPassword'">
          {{ strings.forgotPassword }}
        </Button>
        <Button v-if="mode === 'login' && flows.includes('registration')" type="button" variant="link" size="sm" class="h-auto p-0" @click="mode = 'registration'">
          {{ strings.createAccount }}
        </Button>
        <Button v-if="mode !== 'login'" type="button" variant="link" size="sm" class="h-auto p-0" @click="mode = 'login'">
          {{ strings.backToSignIn }}
        </Button>
      </div>
    </template>
  </LoginCard>
</template>
