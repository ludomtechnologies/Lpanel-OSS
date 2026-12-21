<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import DataTable from '../../shared/components/DataTable.vue'
import DnsRecords from '../../shared/components/DnsRecords.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useTerminalJobs } from '../../shared/terminal-jobs'
import { useAdminApi, type AdminSchema } from '../api'
import { formatDate, useAction, useResource } from '../resource'

const api = useAdminApi()
const terminal = useTerminalJobs()
const history = useResource(api.cpanelImports, 'Could not load cPanel imports.', { keepDataOnError: true })
const accounts = useResource(api.accounts, 'Could not load hosting accounts.')
const plans = useResource(api.plans, 'Could not load hosting plans.')
const clients = useResource((signal) => api.clients(undefined, signal), 'Could not load clients.')
const previewAction = useAction()
const runAction = useAction()
const dnsAction = useAction()
const acknowledged = ref<string[]>([])
const reviewDns = ref<string>()
const emptyRecords: AdminSchema['DnsRecord'][] = []
const clientsAction = useAction()
const source = ref<'upload' | 'local'>('upload')
const targetKind = ref<'existing' | 'new'>('existing')
const file = ref<globalThis.File>()
const filename = ref('')
const accountId = ref<number>()
const ownerId = ref<number>()
const planId = ref<number>()
const username = ref('')
const selectedId = ref<number>()
const selected = computed(() => history.data.value?.find((entry) => entry.preview.id === selectedId.value))
const report = computed(() => selected.value?.report)
const canReleaseApache = computed(() => selected.value?.apache_holds?.some((domain) => acknowledged.value.includes(domain)))
watch(selectedId, () => {
  acknowledged.value = []
  reviewDns.value = undefined
})
const canRun = computed(() => {
  const current = report.value
  return current?.php_version != null
    && current.conflicts.length === 0
    && current.databases.every((database) => database.privileges?.length)
})
const running = (status?: string) => status === 'queued' || status === 'running'

watch(history.pending, (pending, _, onCleanup) => {
  if (pending || !history.data.value?.some(({ preview, run }) => running(preview.status) || running(run?.status))) return
  const timer = globalThis.setTimeout(history.refresh, 1500)
  onCleanup(() => globalThis.clearTimeout(timer))
})

function chooseFile(event: globalThis.Event) {
  file.value = (event.target as globalThis.HTMLInputElement).files?.[0]
}

function loadMoreClients() {
  const next = clients.data.value?.next_before_id
  if (!next) return
  return clientsAction.run(async (signal) => {
    const previous = clients.data.value
    const page = await api.clients(next, signal)
    clients.data.value = { ...page, items: [...(previous?.items ?? []), ...page.items] }
  }, 'Could not load more clients.')
}

function preview() {
  const target: AdminSchema['PreviewRequest']['target'] | undefined = targetKind.value === 'existing'
    ? accountId.value ? { kind: 'existing', account_id: accountId.value } : undefined
    : ownerId.value && planId.value ? { kind: 'new', owner_user_id: ownerId.value, plan_id: planId.value, username: username.value } : undefined
  const upload = file.value
  if (!target || (source.value === 'upload' && !upload)) return
  return previewAction.run(async (signal) => {
    const { archive } = source.value === 'upload' && upload
      ? await api.uploadCpanelArchive(upload, signal)
      : await api.localCpanelArchive(filename.value.trim(), signal)
    const job = await api.previewCpanelImport({ archive, target }, signal)
    selectedId.value = job.id
    await history.refresh()
  }, 'Could not preview the cPanel archive.')
}

function showJob(job: AdminSchema['JobView'], retry = false) {
  if (retry) terminal.dismiss(`job:${job.id}`)
  terminal.track(String(job.id), 'Import from cPanel', '/backups/cpanel-import', true, 'job', job)
}

function run() {
  const current = selected.value
  if (!current || !canRun.value) return
  return runAction.run(async (signal) => {
    const job = await api.runCpanelImport(current.preview.id, acknowledged.value, signal)
    showJob(job, current.run != null)
    await history.refresh()
  }, 'Could not start the cPanel import.')
}

function publishDns(domain: string, siteId: number, records: AdminSchema['DnsRecord'][]) {
  return dnsAction.run(async (signal) => {
    await api.resolveCpanelDns(domain, { site_id: siteId, records }, signal)
    reviewDns.value = undefined
    await history.refresh()
  }, 'Could not publish the reviewed DNS zone.')
}

function autoresponderStatus(box: AdminSchema['SourceMailbox']) {
  const schedule = box.autoresponder
  if (!schedule) return box.vacation ? 'Disabled for review' : '—'
  const now = Date.now() / 1000
  const enabled = box.vacation && schedule.source_rule && schedule.schedule_known
    && (schedule.start == null || schedule.start <= now)
    && (schedule.stop == null || now < schedule.stop)
  return enabled ? 'Active at import' : 'Disabled for review'
}

function scheduleBound(seconds: number | null, defaultLabel: string) {
  return seconds == null ? defaultLabel : new Date(seconds * 1000).toISOString()
}

function size(bytes: number) {
  return `${new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(bytes / (1024 * 1024))} MiB`
}
</script>

<template>
  <section>
    <PageHeader title="Import from cPanel" description="Review websites, databases, mail, DNS, scheduled jobs, and certificates before importing a full backup." />
    <section class="admin-surface">
      <h2>Archive and destination</h2>
      <form method="post" @submit.prevent="preview">
        <fieldset :disabled="previewAction.busy.value" class="form-grid">
          <label class="field">Archive source
            <select v-model="source">
              <option value="upload">Upload archive</option>
              <option value="local">Use a server inbox archive</option>
            </select>
          </label>
          <label v-if="source === 'upload'" class="field">Backup archive
            <input type="file" accept=".gz,application/gzip" required @change="chooseFile">
            <small>cpmove-*.tar.gz or backup-*.tar.gz, up to 2 GiB.</small>
          </label>
          <label v-else class="field">Inbox filename
            <input v-model="filename" maxlength="195" placeholder="cpmove-example.tar.gz" required>
            <small>Place the archive in /var/lib/lpanel/cpanel-inbox on the server.</small>
          </label>
          <label class="field">Destination
            <select v-model="targetKind">
              <option value="existing">Existing hosting account</option>
              <option value="new">New hosting account</option>
            </select>
          </label>
          <label v-if="targetKind === 'existing'" class="field">Hosting account
            <select v-model="accountId" required>
              <option :value="undefined" disabled>Select an account</option>
              <option v-for="account in accounts.data.value?.filter(({ status }) => status === 'active')" :key="account.id" :value="account.id">{{ account.username }}</option>
            </select>
          </label>
          <template v-else>
            <label class="field">Client owner
              <select v-model="ownerId" required>
                <option :value="undefined" disabled>Select a client</option>
                <option v-for="client in clients.data.value?.items" :key="client.id" :value="client.id">{{ client.email }}</option>
              </select>
              <button v-if="clients.data.value?.next_before_id" type="button" :disabled="clientsAction.busy.value" @click="loadMoreClients">Load more clients</button>
            </label>
            <label class="field">Hosting plan
              <select v-model="planId" required>
                <option :value="undefined" disabled>Select a plan</option>
                <option v-for="plan in plans.data.value?.plans" :key="plan.id" :value="plan.id">{{ plan.name }}</option>
              </select>
            </label>
            <label class="field">New account username
              <input v-model="username" pattern="[a-z][a-z0-9]{2,31}" minlength="3" maxlength="32" required>
            </label>
          </template>
        </fieldset>
        <ResourceState v-if="targetKind === 'existing'" :pending="false" :error="accounts.error.value" @retry="accounts.refresh" />
        <template v-else>
          <ResourceState :pending="false" :error="clients.error.value" @retry="clients.refresh" />
          <ResourceState :pending="false" :error="plans.error.value" @retry="plans.refresh" />
        </template>
        <button class="primary" type="submit" :disabled="previewAction.busy.value">{{ previewAction.busy.value ? 'Receiving archive…' : 'Preview import' }}</button>
      </form>
    </section>

    <section class="admin-surface">
      <h2>Recent imports</h2>
      <ResourceState :pending="history.pending.value && !history.data.value" :error="history.error.value" @retry="history.refresh">
        <DataTable v-if="history.data.value?.length" label="cPanel imports" compact :rows="history.data.value" v-slot="{ rows }">
          <thead role="rowgroup"><tr role="row"><th role="columnheader">Requested</th><th role="columnheader">Account</th><th role="columnheader">Status</th><th role="columnheader">Actions</th></tr></thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="row in rows" :key="row.preview.id">
              <td role="cell" data-label="Requested">{{ formatDate(row.preview.created_at) }}</td>
              <td role="cell" data-label="Account">{{ row.report?.username ?? '—' }}</td>
              <td role="cell" data-label="Status">{{ row.run?.status ?? (row.report?.conflicts.length ? 'Conflicts' : row.preview.status === 'ok' ? 'Ready for review' : row.preview.status) }}</td>
              <td role="cell" data-label="Actions">
                <button type="button" :aria-pressed="selectedId === row.preview.id" @click="selectedId = row.preview.id">Review</button>
                <button v-if="row.run" type="button" @click="showJob(row.run)">View progress</button>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <p v-else class="muted">No cPanel previews yet.</p>
      </ResourceState>
    </section>

    <section v-if="selected" class="admin-surface" aria-labelledby="cpanel-preview">
      <h2 id="cpanel-preview">Dry-run report</h2>
      <p v-if="selected.preview.error" role="alert">{{ selected.preview.error }}</p>
      <p v-else-if="!report" role="status">Inspecting the archive…</p>
      <template v-else>
        <p>{{ report.username }} · {{ report.file_entries }} home entries · {{ size(report.file_bytes) }} · PHP {{ report.php_version ?? 'unavailable' }}</p>
        <p>Files outside website document roots are placed in <code>cpanel-home/</code> within the account.</p>
        <DataTable v-if="report.sites.length" label="Website mapping" compact>
          <thead role="rowgroup"><tr role="row"><th role="columnheader">Website</th><th role="columnheader">Archive document root</th><th role="columnheader">Source PHP</th><th role="columnheader">Apache access</th></tr></thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="site in report.sites" :key="site.domain">
              <td role="cell" data-label="Website">{{ site.domain }}<small v-if="site.aliases.length"> · {{ site.aliases.join(', ') }}</small></td>
              <td role="cell" data-label="Archive document root">{{ site.docroot }}</td><td role="cell" data-label="Source PHP">{{ site.php ?? 'Default' }}</td>
              <td role="cell" data-label="Apache access">
                <p v-if="site.access?.denied?.length">Deny access to {{ site.access.denied.join(', ') }}</p>
                <p v-if="site.access?.basic?.length">Require a password for {{ site.access.basic.join(', ') }}</p>
                <template v-if="site.access?.manual_review">
                  <p v-if="selected.run?.status !== 'ok' || selected.apache_holds?.includes(site.domain)">Website access is blocked until an administrator acknowledges the Apache restrictions.</p>
                  <p v-else>Apache restrictions acknowledged.</p>
                  <label v-if="!selected.run || selected.run.status === 'failed' || selected.apache_holds?.includes(site.domain)">
                    <input v-model="acknowledged" type="checkbox" :value="site.domain" :disabled="runAction.busy.value || running(selected.run?.status)">
                    I reviewed the source access restrictions and approve making {{ site.domain }} live.
                  </label>
                </template>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <DataTable v-if="report.databases.length" label="MySQL mapping" compact>
          <thead role="rowgroup"><tr role="row"><th role="columnheader">Source database</th><th role="columnheader">Target database</th><th role="columnheader">Local login</th><th role="columnheader">Privileges</th></tr></thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="database in report.databases" :key="database.source">
              <td role="cell" data-label="Source database">{{ database.source }}<small v-if="database.source_user"> · {{ database.source_user }}</small></td>
              <td role="cell" data-label="Target database">{{ database.name }}</td><td role="cell" data-label="Local login">{{ database.db_user }}</td>
              <td role="cell" data-label="Privileges">{{ database.privileges?.join(', ') ?? 'New preview required' }}</td>
            </tr>
          </tbody>
        </DataTable>
        <p v-if="report.databases.length">Set new passwords in Databases after the import and update application connection settings.</p>
        <template v-if="report.services?.mail?.length">
          <h3>Mail</h3>
          <p v-if="!report.mail_enabled">Mail hosting is disabled on this server.</p>
          <div v-for="domain in report.services.mail" :key="domain.domain">
            <h4>{{ domain.domain }}</h4>
            <DataTable v-if="domain.mailboxes.length" :label="`Mailboxes for ${domain.domain}`" compact>
              <thead role="rowgroup"><tr role="row"><th role="columnheader">Mailbox</th><th role="columnheader">Messages</th><th role="columnheader">Quota</th><th role="columnheader">Password</th><th role="columnheader">Autoresponder</th></tr></thead>
              <tbody role="rowgroup">
                <tr role="row" v-for="box in domain.mailboxes" :key="box.local">
                  <td role="cell" data-label="Mailbox">{{ box.local }}</td><td role="cell" data-label="Messages">{{ box.messages }}</td><td role="cell" data-label="Quota">{{ box.quota_mb }} MiB</td>
                  <td role="cell" data-label="Password">{{ box.reset_password ? 'Reset required' : 'Retained' }}</td>
                  <td role="cell" data-label="Autoresponder">
                    {{ autoresponderStatus(box) }}
                    <small v-if="box.autoresponder?.schedule_known">
                      {{ scheduleBound(box.autoresponder.start, 'Immediate') }} to {{ scheduleBound(box.autoresponder.stop, 'No end') }}
                    </small>
                    <small v-else-if="box.autoresponder">Source schedule unavailable</small>
                  </td>
                </tr>
              </tbody>
            </DataTable>
            <ul v-if="domain.forwarders.length || domain.catch_all">
              <li v-for="rule in domain.forwarders" :key="rule.local">{{ rule.local }} → {{ rule.destination }}</li>
              <li v-if="domain.catch_all">Catch-all → {{ domain.catch_all }}</li>
            </ul>
          </div>
        </template>
        <template v-if="report.services?.dns?.length">
          <h3>DNS</h3>
          <p v-if="!report.dns_enabled">Hosted DNS is disabled. Review these records for manual migration.</p>
          <div v-for="zone in report.services.dns" :key="zone.domain">
            <h4>{{ zone.domain }}</h4>
            <p v-if="zone.manual_review !== false && (selected.run?.status !== 'ok' || selected.dns_holds?.[zone.domain])">Publication is held until an administrator reviews the source zone and supplies the destination records.</p>
            <DataTable v-if="zone.records.length" :label="`DNS records for ${zone.domain}`" compact>
              <thead role="rowgroup"><tr role="row"><th role="columnheader">Name</th><th role="columnheader">Type</th><th role="columnheader">TTL</th><th role="columnheader">Value</th></tr></thead>
              <tbody role="rowgroup">
                <tr role="row" v-for="record in zone.records" :key="`${record.name}:${record.type}:${record.value}`">
                  <td role="cell" data-label="Name">{{ record.name }}</td><td role="cell" data-label="Type">{{ record.type }}</td><td role="cell" data-label="TTL">{{ record.ttl }}</td><td role="cell" data-label="Value">{{ record.value }}</td>
                </tr>
              </tbody>
            </DataTable>
          </div>
        </template>
        <template v-if="Object.keys(selected.dns_holds ?? {}).length">
          <h3>DNS publication on hold</h3>
          <div v-for="(siteId, domain) in selected.dns_holds" :key="domain">
            <button type="button" :aria-expanded="reviewDns === domain" @click="reviewDns = reviewDns === domain ? undefined : domain">Review {{ domain }}</button>
            <template v-if="reviewDns === domain">
              <p>Confirm the delegation and any parent DS records before publishing. Review and edit the destination records below.</p>
              <DnsRecords
                :records="report.services?.dns?.find((zone) => zone.domain === domain)?.records ?? emptyRecords"
                :limit="100"
                :editable="true"
                :busy="dnsAction.busy.value"
                button-label="Publish reviewed records"
                @save="publishDns(domain, siteId, $event)"
              />
            </template>
          </div>
        </template>
        <template v-if="report.services?.cron?.length">
          <h3>Scheduled jobs</h3>
          <ul>
            <li v-for="job in report.services.cron" :key="job.line"><code>{{ job.schedule }} {{ job.php ? 'php ' : '' }}{{ job.path }}</code></li>
          </ul>
        </template>
        <template v-if="report.services?.certificates?.length">
          <h3>Custom TLS certificates</h3>
          <ul><li v-for="domain in report.services.certificates" :key="domain">{{ domain }}</li></ul>
        </template>
        <template v-if="report.services?.needs_certificate?.length">
          <h3>Needs certificate</h3>
          <p>Standard ACME issuance will be queued for {{ report.services.needs_certificate.join(', ') }}.</p>
        </template>
        <template v-if="report.conflicts.length">
          <h3>Conflicts to resolve</h3>
          <ul><li v-for="conflict in report.conflicts" :key="conflict">{{ conflict }}</li></ul>
        </template>
        <template v-if="report.unsupported.length || report.skipped_links">
          <h3>Skipped or changed</h3>
          <ul>
            <li v-for="item in report.unsupported" :key="item">{{ item }}</li>
            <li v-if="report.skipped_links">{{ report.skipped_links }} links outside a mapped file tree or with unsupported targets</li>
          </ul>
        </template>
        <button v-if="canRun && (!selected.run || selected.run.status === 'failed' || selected.run.status === 'ok' && canReleaseApache)" type="button" class="primary" :disabled="runAction.busy.value" @click="run">
          {{ selected.run?.status === 'ok' ? 'Activate acknowledged sites' : selected.run ? 'Resume import' : 'Start import' }}
        </button>
        <p v-if="selected.run?.error" role="alert">{{ selected.run.error }}</p>
        <template v-if="selected.final_report">
          <h3>{{ selected.run?.status === 'ok' ? 'Final report' : 'Import results so far' }}</h3>
          <ul v-if="selected.final_report.applied.length">
            <li v-for="item in selected.final_report.applied" :key="item">{{ item }}</li>
          </ul>
          <template v-if="selected.final_report.skipped.length">
            <h4>Skipped or changed</h4>
            <ul><li v-for="item in selected.final_report.skipped" :key="item">{{ item }}</li></ul>
          </template>
          <p v-else>No skipped items.</p>
        </template>
      </template>
    </section>
  </section>
</template>

<style scoped>
.admin-surface + .admin-surface { margin-block-start: 1rem; }
fieldset { border: 0; padding: 0; margin: 0 0 1rem; min-inline-size: 0; }
.table-layout { margin-block: 1rem; }
</style>
