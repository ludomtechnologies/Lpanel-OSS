// @vitest-environment vue-renderer

import { afterEach, beforeEach, expect, test, vi } from 'vitest'

import WebmailSettings from '../src/admin/views/WebmailSettings.vue'
import { mountAdminTerminal } from './terminal-fixture'

beforeEach(() => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test.each([true, false])('webmail installation availability with hosted mail set to %s', async (mailHosting) => {
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({
    installed: false, enabled: false, issue: null, pending_job_id: null, url: null,
    host: 'webmail.mail.example.test', mail_hosting: mailHosting,
  }))
  const root = await mountAdminTerminal(WebmailSettings, '/settings/webmail')
  const instruction = mailHosting
    ? 'Point webmail.mail.example.test at this server'
    : 'Enable hosted mail before setting up webmail.'
  await vi.waitFor(() => expect(root.content).toContain(instruction))
  expect(root.button('Install and enable webmail').props.disabled).toBe(!mailHosting)
  expect(root.content).not.toContain('Open webmail')
})
