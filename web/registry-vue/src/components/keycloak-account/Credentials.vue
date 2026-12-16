<script setup lang="ts">
import { computed, ref, shallowRef } from 'vue';
import {
  describeError,
  formatDateTime,
  keycloakMessage,
  NativeAuthError,
  PASSKEY_CREDENTIAL_TYPES,
  visibleCredentialTypes,
  type CredentialType,
  type LoginResult,
} from '@p2-inc/keycloak-web';
import { useKeycloak } from '@p2-inc/keycloak-web-vue';
import { cn } from 'cn';
import { RequiredAction, StepUp } from '@/components/keycloak-sign-in';
import { Card, CardContent } from '@/components/ui/card';
import { Separator } from '@/components/ui/separator';
import { titleOr, useAccountResource, useWidgetStrings } from './composables';
import CredentialTypeView from './CredentialTypeView.vue';
import ErrorAlert from './ErrorAlert.vue';
import type { CredentialsProps, CredentialTask } from './types';
import WidgetCard from './WidgetCard.vue';

/*
 * How the user signs in: password, authenticator apps, passkeys, recovery codes… with add, change,
 * rename and remove. Adding runs Keycloak's required action in place; a passkey uses the browser's
 * passkey dialog. Removing asks to confirm and, after `maxAuthAge`, to confirm it's you first.
 */
const props = defineProps<CredentialsProps>();
/** `changed`: after any change (added, renamed, removed). */
const emit = defineEmits<{ changed: [] }>();

const { kc, isAuthenticated } = useKeycloak();
const strings = useWidgetStrings(props);
const formatDate = computed(() => props.formatDate ?? formatDateTime);
const resource = useAccountResource(() => kc.account().credentials());
const task = shallowRef<CredentialTask>();
const confirming = ref(false);
const stepUp = ref(false);
const busy = ref(false);
const taskError = shallowRef<unknown>();
const types = computed(() => visibleCredentialTypes(resource.data.value ?? [], props.hiddenTypes));

function finish(changed: boolean) {
  task.value = undefined;
  confirming.value = false;
  stepUp.value = false;
  if (changed) {
    resource.reload();
    emit('changed');
  }
}

async function run(t: CredentialTask) {
  busy.value = true;
  taskError.value = undefined;
  try {
    if (t.kind === 'remove') await kc.account().removeCredential(t.id);
    if (t.kind === 'rename') await kc.account().renameCredential(t.id, t.label);
    if (t.kind === 'passkey') await kc.registerNewPasskey(props.passkeyLabel);
    finish(true);
  } catch (error) {
    if (t.kind === 'passkey' && error instanceof NativeAuthError && error.code === 'insufficient_authorization') {
      // The sign-in is older than the realm allows for adding a passkey: confirm it's you, then retry.
      task.value = t;
      stepUp.value = true;
    } else if (!(error instanceof NativeAuthError && error.code === 'passkey_cancelled')) {
      taskError.value = error;
    }
  } finally {
    busy.value = false;
  }
}

function confirm() {
  const t = task.value;
  if (t?.kind === 'remove') {
    const age = kc.authenticationAge();
    if (age === undefined || age > (props.maxAuthAge ?? 300)) stepUp.value = true;
    else void run(t);
  } else if (t?.kind === 'rename') {
    void run(t);
  }
}

function action(type: CredentialType, alias: string) {
  if (PASSKEY_CREDENTIAL_TYPES.has(type.type)) void run({ kind: 'passkey' });
  else task.value = { kind: 'action', alias, title: keycloakMessage(strings.value, type.displayName) };
}

function remove(id: string, name: string) {
  task.value = { kind: 'remove', id, name };
  confirming.value = true;
}

function labelChange(label: string) {
  const t = task.value;
  if (t?.kind === 'rename') task.value = { ...t, label };
}

function steppedUp(result: LoginResult) {
  stepUp.value = false;
  const t = task.value;
  if (result.kind === 'authorized' && t !== undefined) void run(t);
  else finish(false);
}

const actionTask = computed(() => (task.value?.kind === 'action' ? task.value : undefined));
const steppingUp = computed(() => stepUp.value && (task.value?.kind === 'remove' || task.value?.kind === 'passkey'));
</script>

<template>
  <Card v-if="isAuthenticated && actionTask" :class="cn('w-full', props.class)" data-kc-widget="credentials">
    <CardContent>
      <RequiredAction
        bare
        :alias="actionTask.alias"
        :title="actionTask.title"
        :strings="props.strings"
        @result="(r) => finish(r.kind === 'authorized' && r.kcActionStatus === 'success')"
      />
    </CardContent>
  </Card>
  <Card v-else-if="isAuthenticated && steppingUp" :class="cn('w-full', props.class)" data-kc-widget="credentials">
    <CardContent>
      <StepUp bare :max-age="0" :strings="props.strings" @result="steppedUp" />
    </CardContent>
  </Card>
  <WidgetCard
    v-else-if="isAuthenticated"
    widget="credentials"
    :title="titleOr(title, strings.credentialsTitle)"
    :description="description"
    :class="props.class"
    :strings="strings"
    :loading="resource.loading.value"
    :error="resource.error.value"
    :reload="resource.reload"
  >
    <ErrorAlert v-if="taskError !== undefined">{{ describeError(strings, taskError) }}</ErrorAlert>
    <div v-for="(type, index) in types" :key="type.type" class="grid gap-4">
      <Separator v-if="index > 0" />
      <CredentialTypeView
        :type="type"
        :strings="strings"
        :format-date="formatDate"
        :task="task"
        :confirming="confirming"
        :busy="busy"
        @action="(alias) => action(type, alias)"
        @rename="(id, label) => (task = { kind: 'rename', id, label })"
        @remove="remove"
        @label-change="labelChange"
        @confirm="confirm"
        @cancel="finish(false)"
      />
    </div>
  </WidgetCard>
</template>
