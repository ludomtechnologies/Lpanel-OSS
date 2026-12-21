// @vitest-environment vue-renderer

import { afterEach, expect, test, vi } from 'vitest'

import CpanelImportView from '../src/admin/views/CpanelImportView.vue'
import { mountAdminTerminal } from './terminal-fixture'

const prefix = '/api/admin/cpanel-imports'
const path = '/backups/cpanel-import'
const created_at = '2026-12-19T01:00:00Z'
const preview = { id: 42, kind: 'cpanel.preview', status: 'ok', created_at, error: null, result: null, finished_at: created_at }
const report = {
  username: 'migrated', owner_user_id: 1, plan_id: 1, file_bytes: 9000, file_entries: 14, skipped_links: 2, php_version: '8.3',
  sites: [{ domain: 'imported.example.test', docroot: 'public_html', aliases: [], php: '8.2' }],
  databases: [{ source: 'legacy_store', source_user: 'legacy_writer', name: 'migrated_store', db_user: 'migrated_writer', privileges: ['SELECT'] }],
  unsupported: ['Mail settings', 'legacy_related — the dump contains foreign keys'], conflicts: [],
}

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test('reviews the dry run and resumes the recorded job in the terminal', async () => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  let resumed = false
  const failed = { ...preview, id: 43, status: 'failed', kind: 'cpanel.import', error: 'Database staging was interrupted.' }
  const running = {
    ...failed, status: 'running', error: null, finished_at: null,
    result: { lines: [{ at: created_at, text: 'Provisioning and restoring migrated_store' }] },
  }
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const url = new URL(request.url).pathname
    if (url === prefix) return Response.json([{ preview, report, run: resumed ? running : failed }])
    if (url === '/api/admin/accounts') return Response.json([])
    if (url === '/api/admin/plans') return Response.json([])
    if (url === '/api/admin/clients') return Response.json({ items: [], next_before_id: null })
    if (url === '/api/auth/csrf') return Response.json({ csrf_token: 'admin-token' })
    if (url === `${prefix}/42/run`) {
      expect(request.method).toBe('POST')
      expect(request.headers.get('X-CSRF-Token')).toBe('admin-token')
      resumed = true
      return Response.json(running, { status: 202 })
    }
    if (url === '/api/admin/jobs/43') return Response.json(running)
    throw new Error(`Unexpected request ${url}`)
  })

  const root = await mountAdminTerminal(CpanelImportView, path)
  await vi.waitFor(() => expect(root.content).toContain('Recent imports'))
  await vi.waitFor(() => expect(root.content).toContain('migrated'))
  expect(root.content).not.toContain('Resume import')
  root.button('Review').click()
  await vi.waitFor(() => expect(root.content).toContain('Dry-run report'))
  expect(root.content).toContain('imported.example.test')
  expect(root.content).toContain('migrated_writer')
  expect(root.content).toContain('SELECT')
  expect(root.content).toContain('the dump contains foreign keys')
  expect(root.content).toContain('Mail settings')
  expect(root.content).toContain('Database staging was interrupted.')
  root.button('Resume import').click()
  await vi.waitFor(() => expect(root.content).toContain('Provisioning and restoring migrated_store'))
  expect(resumed).toBe(true)
})

test.each([
  [{ ...report, conflicts: ['Domain or alias is already in use.'] }, 'Domain or alias is already in use.'],
  [{ ...report, databases: report.databases.map((database) => ({ ...database, privileges: null })) }, 'New preview required'],
])('requires an actionable preview before starting an import', async (previewReport, message) => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = new URL((input as Request).url).pathname
    if (url === prefix) return Response.json([{ preview, report: previewReport, run: null }])
    if (url === '/api/admin/clients') return Response.json({ items: [], next_before_id: null })
    if (url === '/api/admin/accounts' || url === '/api/admin/plans') return Response.json([])
    throw new Error(`Unexpected request ${url}`)
  })
  const root = await mountAdminTerminal(CpanelImportView, path)
  await vi.waitFor(() => expect(root.content).toContain('migrated'))
  root.button('Review').click()
  await vi.waitFor(() => expect(root.content).toContain(message))
  expect(root.content).not.toContain('Start import')
})

test('shows source service mappings and the completed import report', async () => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const domain = 'imported.example.test'
  const withServices = {
    ...report,
    sites: report.sites.map((site) => ({ ...site, access: { manual_review: true, denied: [], basic: [] } })),
    mail_enabled: true,
    dns_enabled: false,
    services: {
      mail: [{
        domain, mailboxes: [{
          local: 'support', messages: 3, quota_mb: 20, reset_password: true, vacation: 'Away',
          autoresponder: { source_rule: true, schedule_known: true, start: 1735689600, stop: 1735776000 },
        }],
        forwarders: [{ local: 'hello', destination: `support@${domain}` }], catch_all: null,
      }],
      dns: [{ domain, manual_review: true, records: [{ name: '@', type: 'A', ttl: 300, value: '192.0.2.4' }] }],
      cron: [{ line: 5, schedule: '*/5 * * * *', php: true, path: `web/${domain}/public_html/job.php`, args: [] }],
      certificates: [domain], needs_certificate: ['other.example.net'],
    },
  }
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = new URL((input as Request).url).pathname
    if (url === prefix) return Response.json([{
      preview, report: withServices, run: { ...preview, id: 43, kind: 'cpanel.import' },
      apache_holds: [domain], dns_holds: { [domain]: 5 },
      final_report: {
        applied: [`${domain}: custom TLS certificate installed.`],
        skipped: [`support@${domain}: set a new mailbox password in the client panel.`],
      },
    }])
    if (url === '/api/admin/clients') return Response.json({ items: [], next_before_id: null })
    if (url === '/api/admin/accounts' || url === '/api/admin/plans') return Response.json([])
    throw new Error(`Unexpected request ${url}`)
  })
  const root = await mountAdminTerminal(CpanelImportView, path)
  await vi.waitFor(() => expect(root.content).toContain('migrated'))
  root.button('Review').click()
  await vi.waitFor(() => expect(root.content).toContain('Final report'))
  expect(root.content).toContain('Website access is blocked')
  expect(root.content).toContain('DNS publication on hold')
  expect(root.content).toContain('Disabled for review')
  expect(root.content).toContain('2025-01-01T00:00:00.000Z')
  expect(root.content).toContain('Standard ACME issuance will be queued for other.example.net')
  expect(root.content).toContain('Reset required')
  expect(root.content).toContain('192.0.2.4')
  expect(root.content).toContain('Hosted DNS is disabled')
  expect(root.content).toContain('Publication is held until an administrator reviews the source zone')
  expect(root.content).toContain('public_html/job.php')
  expect(root.content).toContain('custom TLS certificate installed')
  expect(root.content).toContain('set a new mailbox password')
})
