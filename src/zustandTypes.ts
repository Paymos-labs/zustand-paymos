/**
 * Structural TypeScript definitions compatible with Zustand `^4.5.0 || ^5.0.0`
 * (`zustand/vanilla`, `zustand`, and `zustand/middleware` `persist`) with ZERO
 * runtime imports of `zustand`.
 *
 * 100% browser-safe and Node.js-safe.
 */

export type ZustandSetState<T> = {
  _(
    partial: T | Partial<T> | ((state: T) => T | Partial<T>),
    replace?: false,
  ): void;
  _(state: T | ((state: T) => T), replace: true): void;
}["_"];

export type ZustandGetState<T> = () => T;

export type ZustandSubscribeListener<T> = (state: T, prevState: T) => void;

export interface ZustandStoreApi<T> {
  setState: ZustandSetState<T>;
  getState: ZustandGetState<T>;
  getInitialState?: ZustandGetState<T>;
  subscribe: (listener: ZustandSubscribeListener<T>) => () => void;
}

export type ZustandStateCreator<T, TFull = T> = (
  set: ZustandSetState<TFull>,
  get: ZustandGetState<TFull>,
  api: ZustandStoreApi<TFull>,
) => T;

/**
 * Structural equivalent of Zustand `zustand/middleware`'s `StateStorage` interface,
 * accepted directly by `createJSONStorage(() => createPaymosSafeStorage(baseStorage))`.
 */
export interface ZustandStateStorage {
  getItem: (name: string) => string | null | Promise<string | null>;
  setItem: (name: string, value: string) => unknown | Promise<unknown>;
  removeItem: (name: string) => unknown | Promise<unknown>;
}

/** Structural equivalent of Zustand `zustand/middleware`'s `StorageValue<S>`. */
export interface ZustandStorageValue<S> {
  state: S;
  version?: number;
}

/**
 * Structural equivalent of Zustand `zustand/middleware`'s `PersistStorage<S>`,
 * usable directly as `persist(creator, { name, storage: createPaymosPersistStorage(...) })`.
 */
export interface ZustandPersistStorage<S> {
  getItem: (
    name: string,
  ) => ZustandStorageValue<S> | null | Promise<ZustandStorageValue<S> | null>;
  setItem: (name: string, value: ZustandStorageValue<S>) => unknown | Promise<unknown>;
  removeItem: (name: string) => unknown | Promise<unknown>;
}
