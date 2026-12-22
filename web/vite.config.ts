import { readFileSync } from 'node:fs'
import { basename } from 'node:path'
import { fileURLToPath } from 'node:url'

import vueI18n from '@intlify/unplugin-vue-i18n/vite'
import vue from '@vitejs/plugin-vue'
import { defineConfig } from 'vite'

export default defineConfig(({ mode }) => ({
  server: {
    warmup: {
      // Compile lazy admin routes and their shared components before SSR navigation.
      ssrFiles: mode === 'test'
        ? ['./src/admin/views/*.vue', './src/shared/{components,views}/*.vue']
        : [],
    },
  },
  plugins: [
    vueI18n({
      include: fileURLToPath(new URL('./src/shared/locales/*.json', import.meta.url)),
      runtimeOnly: true,
      dropMessageCompiler: true,
      compositionOnly: true,
    }),
    vue({
      template: {
        // The component tests use a renderer without an HTML parser for static nodes.
        compilerOptions: { hoistStatic: mode !== 'test' },
      },
    }),
    {
      name: 'lpanel-html-messages',
      transformIndexHtml(html) {
        const messages: Record<string, string> = JSON.parse(readFileSync(
          new URL('./src/shared/locales/en.json', import.meta.url), 'utf8',
        ))
        return html.replace(/%i18n:(\w+)%/g, (_, key: string) => {
          if (!Object.hasOwn(messages, key)) throw new Error(`Unknown HTML message: ${key}`)
          return messages[key].replace(/[&<>"']/g, character =>
            ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]!,
          )
        })
      },
    },
    {
      name: 'lpanel-public-assets',
      apply({ root }) {
        const app = root && basename(root)
        return app === 'admin' || app === 'panel' || app === 'landing'
      },
      config() {
        return { publicDir: fileURLToPath(new URL('./src/shared/public/', import.meta.url)) }
      },
      generateBundle() {
        const licenses: Record<string, string> = { Inter: '@fontsource-variable/inter', Lucide: '@lucide/vue' }
        for (const id of this.getModuleIds()) {
          if (id.includes('/node_modules/@xterm/xterm/')) licenses['xterm'] = '@xterm/xterm'
          if (id.includes('/node_modules/@xterm/addon-fit/')) licenses['xterm-fit'] = '@xterm/addon-fit'
        }
        for (const [name, dependency] of Object.entries(licenses)) {
          this.emitFile({
            type: 'asset',
            fileName: `licenses/${name}.txt`,
            source: readFileSync(new URL(`./node_modules/${dependency}/LICENSE`, import.meta.url)),
          })
        }
      },
    },
  ],
  resolve: {
    alias: {
      'vitest-environment-vue-renderer': fileURLToPath(new URL('./tests/vue-renderer-environment.ts', import.meta.url)),
    },
  },
}))
