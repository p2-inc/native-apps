<script setup lang="ts">
import { computed, Comment, Fragment, type Component, type FunctionalComponent, type VNode } from 'vue';
import { CircleAlertIcon, ExternalLinkIcon, Loader2Icon, RotateCcwIcon } from '@lucide/vue';
import {
  alternativeChallenges,
  errorMessage,
  failureMessage,
  type ChallengeAnswer,
  type LoginControllerOptions,
  type LoginResult,
  type LoginState,
  type LoginStrings,
} from '@p2-inc/keycloak-web';
import { useKeycloak } from '@p2-inc/keycloak-web-vue';
import { useLogin, type ChallengeComponents, type ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { cn } from 'cn';
import { challengeComponents } from '@/components/keycloak-challenges';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card';
import { loginCardDefaults, type LoginCardProps } from './types';

/*
 * Sign-in, sign-up, password reset, step-up and app-initiated actions for Keycloak, styled with
 * shadcn-vue. The flow comes from Keycloak (@p2-inc/keycloak-web-vue-components' `useLogin`): change
 * it in the admin console and these screens follow. This file is yours to edit.
 */

const props = withDefaults(defineProps<LoginCardProps & { options: LoginControllerOptions }>(), loginCardDefaults);
const emit = defineEmits<{ result: [result: LoginResult] }>();
/** `#footer="{ state }"`: rendered under the card's content, e.g. links to other views. */
const slots = defineSlots<{ footer?: (props: { state: LoginState }) => VNode[] }>();

const context = useKeycloak();
const strings = computed<LoginStrings>(() => ({ ...context.strings, ...props.strings }));
const { controller, state } = useLogin({
  ...props.options,
  ...(props.autoSelectPasskey !== undefined && { autoSelectPasskey: props.autoSelectPasskey }),
  ...(props.passkeyAutofill !== undefined && { passkeyAutofill: props.passkeyAutofill }),
  onResult: (result) => emit('result', result),
});
const components = computed<ChallengeComponents>(() => ({ ...challengeComponents, ...props.components }));
const submit = (answer: ChallengeAnswer) => {
  const phase = controller.state.phase;
  return phase.kind === 'challenges' ? controller.submit(answer, phase.selected) : Promise.resolve();
};

/** The props a replacement component declares, so the others don't land on its root element as attributes. */
function declaredOnly(component: Component, all: ChallengeProps): Partial<ChallengeProps> {
  const declared = (component as { props?: readonly string[] | Record<string, unknown> }).props;
  if (declared === undefined) return all;
  const names = new Set(Array.isArray(declared) ? declared : Object.keys(declared));
  return Object.fromEntries(Object.entries(all).filter(([name]) => names.has(name)));
}

const phase = computed(() => state.value.phase);
const challenge = computed(() => {
  const current = state.value;
  const p = current.phase;
  if (p.kind !== 'challenges') return undefined;
  const component = components.value[p.selected.type] as Component;
  const all: ChallengeProps = {
    challenge: p.selected,
    challenges: p.challenges,
    context: p.context,
    controller,
    strings: strings.value,
    isSubmitting: current.isSubmitting,
    verifying: current.verifying === true,
    submit,
  };
  return { component, key: `${p.selected.id}:${p.selected.wireType}`, props: declaredOnly(component, all), alternatives: alternativeChallenges(p) };
});
const failure = computed(() => failureMessage(strings.value, phase.value));
const showCancel = computed(() => {
  const p = phase.value;
  return (props.showCancel ?? props.options.mode?.kind !== 'login') && p.kind !== 'finished' && !(p.kind === 'challenges' && p.selected.skippable);
});
const heading = computed(() => props.title ?? strings.value.signIn);
const description = computed(() => {
  const p = phase.value;
  const name = p.kind === 'challenges' ? (p.context.displayName ?? p.context.username) : undefined;
  return name ? strings.value.signingInAs(name) : undefined;
});

function hasContent(nodes: VNode[] | undefined): boolean {
  return (nodes ?? []).some((n) => n.type !== Comment && !(n.type === Fragment && Array.isArray(n.children) && !hasContent(n.children as VNode[])));
}
const hasFooter = () => hasContent(slots.footer?.({ state: state.value }));

/** Renders its children: the content without `<CardContent>` around it when `bare`. */
const Passthrough: FunctionalComponent = (_, { slots: s }) => s.default?.();
</script>

<template>
  <component
    :is="bare ? 'div' : Card"
    :class="bare ? cn('grid gap-4', props.class) : cn('w-full max-w-sm', props.class)"
    :data-kc-phase="phase.kind"
    :aria-busy="state.isSubmitting"
  >
    <template v-if="bare">
      <h2 v-if="title !== null" class="text-lg leading-none font-semibold">{{ heading }}</h2>
      <p v-if="description" class="text-muted-foreground -mt-2 text-sm">{{ description }}</p>
    </template>
    <CardHeader v-else-if="title !== null || description">
      <CardTitle v-if="title !== null" class="text-xl">{{ heading }}</CardTitle>
      <CardDescription v-if="description">{{ description }}</CardDescription>
    </CardHeader>
    <component :is="bare ? Passthrough : CardContent">
      <div class="grid gap-4">
        <Alert v-if="state.messageCode" variant="destructive">
          <CircleAlertIcon />
          <AlertDescription>{{ errorMessage(strings, state.messageCode, state.message) }}</AlertDescription>
        </Alert>
        <p v-if="phase.kind === 'starting'" class="text-muted-foreground flex items-center gap-2 text-sm" role="status">
          <Loader2Icon class="size-4 animate-spin" />
          {{ strings.contactingServer }}
        </p>
        <template v-if="failure !== undefined">
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertDescription>{{ failure }}</AlertDescription>
          </Alert>
          <Button type="button" class="w-full" data-kc-action="retry" @click="controller.restart()">
            <RotateCcwIcon />
            {{ strings.retry }}
          </Button>
        </template>
        <component :is="challenge.component" v-if="challenge" :key="challenge.key" v-bind="challenge.props" />
        <div v-if="phase.kind === 'redirectToWeb'" class="grid gap-4" data-kc-challenge="redirect_to_web">
          <p class="text-muted-foreground text-sm">{{ strings.completeInPopup }}</p>
          <Button type="button" class="w-full" :disabled="state.isSubmitting" @click="controller.openBrowser()">
            <ExternalLinkIcon />
            {{ strings.openWindow }}
          </Button>
        </div>
        <div v-if="challenge && challenge.alternatives.length > 0" class="grid gap-2" role="group" :aria-label="strings.tryAnotherWay">
          <div class="text-muted-foreground flex items-center gap-3 text-xs uppercase">
            <span class="bg-border h-px flex-1" />
            {{ strings.tryAnotherWay }}
            <span class="bg-border h-px flex-1" />
          </div>
          <Button
            v-for="c in challenge.alternatives"
            :key="`${c.id}:${c.wireType}`"
            type="button"
            variant="ghost"
            class="w-full"
            :disabled="state.isSubmitting"
            @click="controller.select(c)"
          >
            {{ c.label ?? strings.alternative(c.wireType) }}
          </Button>
        </div>
        <Button v-if="showCancel" type="button" variant="ghost" class="w-full" @click="controller.cancel()">{{ strings.cancel }}</Button>
      </div>
    </component>
    <slot v-if="bare" name="footer" :state="state" />
    <CardFooter v-else-if="hasFooter()" class="flex-col gap-2">
      <slot name="footer" :state="state" />
    </CardFooter>
  </component>
</template>
