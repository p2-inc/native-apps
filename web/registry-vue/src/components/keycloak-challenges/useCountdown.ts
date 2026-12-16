import { computed, onScopeDispose, ref, watch, type ComputedRef } from 'vue';
import { millisUntil } from '@p2-inc/keycloak-web';

/** Seconds until `instant()` (epoch ms), ticking once a second. */
export function useCountdown(instant: () => number | undefined): ComputedRef<number> {
  const tick = ref(0);
  let timer: ReturnType<typeof setInterval> | undefined;
  const stop = () => {
    if (timer !== undefined) clearInterval(timer);
    timer = undefined;
  };
  watch(
    instant,
    (at) => {
      stop();
      if (millisUntil(at) <= 0) return;
      timer = setInterval(() => {
        tick.value += 1;
        if (millisUntil(at) <= 0) stop();
      }, 1000);
    },
    { immediate: true }
  );
  onScopeDispose(stop);
  // Reads the clock on every tick: a new instant counts from now, not from when the screen mounted.
  return computed(() => {
    void tick.value;
    return Math.ceil(millisUntil(instant()) / 1000);
  });
}
