import { computed, ref, shallowRef, watch, type ComputedRef, type Ref } from 'vue';
import type { LoginStrings } from '@p2-inc/keycloak-web';
import { useKeycloak } from '@p2-inc/keycloak-web-vue';

/** The default strings with the plugin's and the widget's own applied. */
export function useWidgetStrings(props: { strings?: Partial<LoginStrings> | undefined }): ComputedRef<LoginStrings> {
  const { strings } = useKeycloak();
  return computed(() => ({ ...strings, ...props.strings }));
}

export interface AccountResource<T> {
  data: Readonly<Ref<T | undefined>>;
  error: Readonly<Ref<unknown>>;
  loading: Readonly<Ref<boolean>>;
  reload: () => void;
}

/** Loads `load()` while signed in, again on `reload()`. */
export function useAccountResource<T>(load: () => Promise<T>): AccountResource<T> {
  const { isAuthenticated } = useKeycloak();
  const data = shallowRef<T>();
  const error = shallowRef<unknown>();
  const loading = ref(true);
  const generation = ref(0);
  watch(
    [isAuthenticated, generation],
    ([signedIn], _, onCleanup) => {
      if (!signedIn) return;
      let active = true;
      onCleanup(() => {
        active = false;
      });
      loading.value = true;
      load().then(
        (result) => {
          if (!active) return;
          data.value = result;
          error.value = undefined;
          loading.value = false;
        },
        (e: unknown) => {
          if (!active) return;
          data.value = undefined;
          error.value = e;
          loading.value = false;
        }
      );
    },
    { immediate: true }
  );
  return { data, error, loading, reload: () => (generation.value += 1) };
}

/** The widget heading: the default when `title` is not given, none when it is `null`. */
export function titleOr(title: string | null | undefined, fallback: string): string | null {
  return title === undefined ? fallback : title;
}
