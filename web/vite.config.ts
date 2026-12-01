import { fileURLToPath } from 'node:url'

import vue from '@vitejs/plugin-vue'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [vue()],
  resolve: {
    alias: {
      'vitest-environment-vue-renderer': fileURLToPath(new URL('./tests/vue-renderer-environment.ts', import.meta.url)),
    },
  },
})
