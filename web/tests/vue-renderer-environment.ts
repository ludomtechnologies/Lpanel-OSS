import type { Environment } from 'vitest/environments'

// Compile Vue templates for the custom renderer while keeping the Node runtime.
export default {
  name: 'vue-renderer',
  viteEnvironment: 'client',
  setup: () => ({ teardown() {} }),
} satisfies Environment
