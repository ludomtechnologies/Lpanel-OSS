import { expect, test } from 'vitest'
import { createSSRApp } from 'vue'
import { renderToString } from 'vue/server-renderer'

import Admin from '../src/admin/App.vue'
import Landing from '../src/landing/App.vue'
import Panel from '../src/panel/App.vue'

test.each([
  ['Lpanel Admin', Admin],
  ['Lpanel Client Panel', Panel],
  ['Lpanel Hosting', Landing],
] as const)('%s renders its heading', async (title, app) => {
  expect(await renderToString(createSSRApp(app))).toContain(`<h1>${title}</h1>`)
})
