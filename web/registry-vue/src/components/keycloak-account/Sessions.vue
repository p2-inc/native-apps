<script setup lang="ts">
import { computed, shallowRef } from 'vue';
import { Loader2Icon, MonitorSmartphoneIcon } from '@lucide/vue';
import { describeError, deviceName, formatDateTime, sessionEntries } from '@p2-inc/keycloak-web';
import { useKeycloak } from '@p2-inc/keycloak-web-vue';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { titleOr, useAccountResource, useWidgetStrings } from './composables';
import ErrorAlert from './ErrorAlert.vue';
import type { AccountWidgetProps } from './types';
import WidgetCard from './WidgetCard.vue';

// Where the user is signed in, with sign-out per session and "everywhere else".
const props = defineProps<AccountWidgetProps>();
/** `changed`: after a session was signed out. */
const emit = defineEmits<{ changed: [] }>();

const { kc, isAuthenticated } = useKeycloak();
const strings = useWidgetStrings(props);
const formatDate = computed(() => props.formatDate ?? formatDateTime);
const resource = useAccountResource(() => kc.account().devices());
const busy = shallowRef<string>();
const taskError = shallowRef<unknown>();
const sessions = computed(() => sessionEntries(resource.data.value ?? []));
const others = computed(() => sessions.value.some((s) => !s.session.current));

async function signOut(key: string, action: () => Promise<void>) {
  busy.value = key;
  taskError.value = undefined;
  try {
    await action();
    resource.reload();
    emit('changed');
  } catch (error) {
    taskError.value = error;
  } finally {
    busy.value = undefined;
  }
}

function details(session: { ipAddress?: string | undefined; lastAccess?: number | undefined }) {
  return [session.ipAddress, session.lastAccess !== undefined ? strings.value.lastActive(formatDate.value(session.lastAccess)) : undefined].filter(Boolean).join(' · ');
}
</script>

<template>
  <WidgetCard
    v-if="isAuthenticated"
    widget="sessions"
    :title="titleOr(title, strings.sessionsTitle)"
    :description="description"
    :class="props.class"
    :strings="strings"
    :loading="resource.loading.value"
    :error="resource.error.value"
    :reload="resource.reload"
  >
    <ErrorAlert v-if="taskError !== undefined">{{ describeError(strings, taskError) }}</ErrorAlert>
    <ul v-if="sessions.length > 0" class="divide-y rounded-md border">
      <li v-for="entry in sessions" :key="entry.session.id" class="flex items-center gap-3 p-3" :data-kc-session="entry.session.id">
        <MonitorSmartphoneIcon class="text-muted-foreground size-4 shrink-0" />
        <div class="grid min-w-0 flex-1 gap-0.5">
          <span class="flex items-center gap-2 text-sm font-medium">
            <span class="truncate">{{ deviceName(entry) }}</span>
            <Badge v-if="entry.session.current" variant="secondary">{{ strings.thisDevice }}</Badge>
          </span>
          <span v-if="details(entry.session)" class="text-muted-foreground text-xs">{{ details(entry.session) }}</span>
          <span v-if="entry.session.clients.length > 0" class="text-muted-foreground truncate text-xs">
            {{ entry.session.clients.map((c) => c.clientName || c.clientId).join(', ') }}
          </span>
        </div>
        <Button
          v-if="!entry.session.current"
          type="button"
          size="sm"
          variant="ghost"
          :disabled="busy !== undefined"
          @click="signOut(entry.session.id, () => kc.account().signOutSession(entry.session.id))"
        >
          {{ strings.signOutSession }}
        </Button>
      </li>
    </ul>
    <div v-if="others">
      <Button type="button" variant="destructive" :disabled="busy !== undefined" @click="signOut('*', () => kc.account().signOutOtherSessions())">
        <Loader2Icon v-if="busy === '*'" class="animate-spin" />
        {{ strings.signOutOtherSessions }}
      </Button>
    </div>
  </WidgetCard>
</template>
