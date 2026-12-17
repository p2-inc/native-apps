<script setup lang="ts">
import { computed } from 'vue';
import { KeyRoundIcon } from '@lucide/vue';
import { isSingleCredentialType, keycloakMessage, type CredentialType, type LoginStrings } from '@p2-inc/keycloak-web';
import { TextField } from '@/components/keycloak-challenges';
import { Button } from '@/components/ui/button';
import type { CredentialTask } from './types';

const props = defineProps<{
  type: CredentialType;
  strings: LoginStrings;
  formatDate: (ms: number) => string;
  task: CredentialTask | undefined;
  confirming: boolean;
  busy: boolean;
}>();
const emit = defineEmits<{
  action: [alias: string];
  rename: [id: string, label: string];
  remove: [id: string, name: string];
  labelChange: [label: string];
  confirm: [];
  cancel: [];
}>();

const typeName = computed(() => keycloakMessage(props.strings, props.type.displayName));
const single = computed(() => isSingleCredentialType(props.type));
const canAdd = computed(() => props.type.createAction && !(single.value && props.type.credentials.length > 0));
/** The label being edited when credential `id` is being renamed. */
const renaming = (id: string) => (props.task?.kind === 'rename' && props.task.id === id ? props.task.label : undefined);
const removing = (id: string) => props.task?.kind === 'remove' && props.task.id === id && props.confirming;
</script>

<template>
  <section class="grid gap-3" :data-kc-credential-type="type.type">
    <div class="flex items-start justify-between gap-4">
      <div class="grid gap-1">
        <h3 class="text-sm font-medium">{{ typeName }}</h3>
        <p v-if="type.helpText" class="text-muted-foreground text-sm">{{ keycloakMessage(strings, type.helpText) }}</p>
      </div>
      <Button v-if="canAdd" type="button" size="sm" variant="outline" @click="emit('action', type.createAction!)">{{ strings.add }}</Button>
    </div>
    <ul v-if="type.credentials.length > 0" class="divide-y rounded-md border">
      <li v-for="c in type.credentials" :key="c.id" class="flex flex-wrap items-center gap-3 p-3" :data-kc-credential="c.id">
        <form v-if="renaming(c.id) !== undefined" class="grid w-full gap-3" @submit.prevent="emit('confirm')">
          <TextField
            :model-value="renaming(c.id)"
            :label="strings.credentialLabel"
            name="label"
            autofocus
            :disabled="busy"
            @update:model-value="(label) => emit('labelChange', label)"
          />
          <div class="flex gap-2">
            <Button type="submit" size="sm" :disabled="busy || renaming(c.id)!.trim() === ''">{{ strings.save }}</Button>
            <Button type="button" size="sm" variant="ghost" @click="emit('cancel')">{{ strings.cancel }}</Button>
          </div>
        </form>
        <template v-else>
          <KeyRoundIcon class="text-muted-foreground size-4 shrink-0" />
          <div class="grid min-w-0 flex-1 gap-0.5">
            <span class="truncate text-sm font-medium">{{ c.userLabel || typeName }}</span>
            <span v-if="c.createdDate !== undefined" class="text-muted-foreground text-xs">{{ strings.addedOn(formatDate(c.createdDate)) }}</span>
          </div>
          <div v-if="removing(c.id)" class="flex w-full flex-wrap items-center justify-end gap-2 sm:w-auto" role="group">
            <span class="text-muted-foreground text-sm">{{ strings.removeConfirm(c.userLabel || typeName) }}</span>
            <Button type="button" size="sm" variant="destructive" :disabled="busy" @click="emit('confirm')">{{ strings.remove }}</Button>
            <Button type="button" size="sm" variant="ghost" @click="emit('cancel')">{{ strings.cancel }}</Button>
          </div>
          <div v-else class="flex gap-1">
            <Button v-if="single && type.updateAction" type="button" size="sm" variant="ghost" @click="emit('action', type.updateAction!)">{{ strings.change }}</Button>
            <Button v-if="!single" type="button" size="sm" variant="ghost" @click="emit('rename', c.id, c.userLabel ?? '')">{{ strings.rename }}</Button>
            <Button v-if="type.removeable" type="button" size="sm" variant="ghost" class="text-destructive" @click="emit('remove', c.id, c.userLabel || typeName)">
              {{ strings.remove }}
            </Button>
          </div>
        </template>
      </li>
    </ul>
  </section>
</template>
