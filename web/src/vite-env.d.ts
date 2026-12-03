/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Optional absolute API origin, e.g. "https://scanner.example.com". Defaults to same-origin. */
  readonly VITE_API_BASE?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}

interface Window {
  /** Error reporter installed by the inline probe in index.html (absent in tests). */
  __cgReport?: (kind: 'error' | 'unhandledrejection' | 'render' | 'boot', message: string) => void;
}
