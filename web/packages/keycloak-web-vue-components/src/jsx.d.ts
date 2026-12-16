// With `jsx: react-jsx`, TypeScript checks JSX children as a `children` prop, which Vue's JSX types
// (`vue/jsx-runtime`) don't declare; Vue's runtime passes them to `h()` as its children argument.
// Only for compiling this package: tsc doesn't emit this file and the emitted declarations hold no JSX.
import 'vue';

declare module 'vue' {
  interface ReservedProps {
    children?: unknown;
  }
}
