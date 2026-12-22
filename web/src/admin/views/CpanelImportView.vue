<script setup lang="ts">
import { adminStatus } from '../status'
import { formatNumber } from '../../shared/format'
import { t } from '../../shared/i18n'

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
const history = useResource(api.cpanelImports, () => t('couldNotLoadCpanelImports'), { keepDataOnError: true })
const accounts = useResource(api.accounts, () => t('couldNotLoadHostingAccounts'))
const plans = useResource(api.plans, () => t('couldNotLoadHostingPlans'))
const clients = useResource((signal) => api.clients(undefined, signal), () => t('couldNotLoadClients'))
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
  }, t('couldNotLoadMoreClients'))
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
  }, t('couldNotPreviewTheCpanelArchive'))
}

function showJob(job: AdminSchema['JobView'], retry = false) {
  if (retry) terminal.dismiss(`job:${job.id}`)
  terminal.track(String(job.id), t('importFromCpanel'), '/backups/cpanel-import', true, 'job', job)
}

function run() {
  const current = selected.value
  if (!current || !canRun.value) return
  return runAction.run(async (signal) => {
    const job = await api.runCpanelImport(current.preview.id, acknowledged.value, signal)
    showJob(job, current.run != null)
    await history.refresh()
  }, t('couldNotStartTheCpanelImport'))
}

function publishDns(domain: string, siteId: number, records: AdminSchema['DnsRecord'][]) {
  return dnsAction.run(async (signal) => {
    await api.resolveCpanelDns(domain, { site_id: siteId, records }, signal)
    reviewDns.value = undefined
    await history.refresh()
  }, t('couldNotPublishTheReviewedDnsZone'))
}

function autoresponderStatus(box: AdminSchema['SourceMailbox']) {
  const schedule = box.autoresponder
  if (!schedule) return box.vacation ? t('disabledForReview') : '—'
  const now = Date.now() / 1000
  const enabled = box.vacation && schedule.source_rule && schedule.schedule_known
    && (schedule.start == null || schedule.start <= now)
    && (schedule.stop == null || now < schedule.stop)
  return enabled ? t('activeAtImport') : t('disabledForReview')
}

function scheduleBound(seconds: number | null, defaultLabel: string) {
  return seconds == null ? defaultLabel : new Date(seconds * 1000).toISOString()
}

function size(bytes: number) {
  return `${formatNumber(bytes / (1024 * 1024), { maximumFractionDigits: 1 })} MiB`
}
</script>

<template>
  <section>
    <PageHeader :title="t('importFromCpanel')" :description="t('reviewWebsitesDatabasesMailDnsScheduledJobsAndCertificates')" />
    <section class="admin-surface">
      <h2>{{ t('archiveAndDestination') }}</h2>
      <form method="post" @submit.prevent="preview">
        <fieldset :disabled="previewAction.busy.value" class="form-grid">
          <label class="field">{{ t('archiveSource') }}
            <select v-model="source">
              <option value="upload">{{ t('uploadArchive') }}</option>
              <option value="local">{{ t('useAServerInboxArchive') }}</option>
            </select>
          </label>
          <label v-if="source === 'upload'" class="field">{{ t('backupArchive') }}
            <input type="file" accept=".gz,application/gzip" required @change="chooseFile">
            <small>{{ t('cpmoveTarGzOrBackupTarGzUpTo') }}</small>
          </label>
          <label v-else class="field">{{ t('inboxFilename') }}
            <input v-model="filename" maxlength="195" placeholder="cpmove-example.tar.gz" required>
            <small>{{ t('placeTheArchiveInVarLibLpanelCpanelInbox') }}</small>
          </label>
          <label class="field">{{ t('destination') }}
            <select v-model="targetKind">
              <option value="existing">{{ t('existingHostingAccount') }}</option>
              <option value="new">{{ t('newHostingAccount') }}</option>
            </select>
          </label>
          <label v-if="targetKind === 'existing'" class="field">{{ t('hostingAccount') }}
            <select v-model="accountId" required>
              <option :value="undefined" disabled>{{ t('selectAnAccount') }}</option>
              <option v-for="account in accounts.data.value?.filter(({ status }) => status === 'active')" :key="account.id" :value="account.id">{{ account.username }}</option>
            </select>
          </label>
          <template v-else>
            <label class="field">{{ t('clientOwner') }}
              <select v-model="ownerId" required>
                <option :value="undefined" disabled>{{ t('selectAClient') }}</option>
                <option v-for="client in clients.data.value?.items" :key="client.id" :value="client.id">{{ client.email }}</option>
              </select>
              <button v-if="clients.data.value?.next_before_id" type="button" :disabled="clientsAction.busy.value" @click="loadMoreClients">{{ t('loadMoreClients') }}</button>
            </label>
            <label class="field">{{ t('hostingPlan') }}
              <select v-model="planId" required>
                <option :value="undefined" disabled>{{ t('selectAPlan') }}</option>
                <option v-for="plan in plans.data.value?.plans" :key="plan.id" :value="plan.id">{{ plan.name }}</option>
              </select>
            </label>
            <label class="field">{{ t('newAccountUsername') }}
              <input v-model="username" pattern="[a-z][a-z0-9]{2,31}" minlength="3" maxlength="32" required>
            </label>
          </template>
        </fieldset>
        <ResourceState v-if="targetKind === 'existing'" :pending="false" :error="accounts.error.value" @retry="accounts.refresh" />
        <template v-else>
          <ResourceState :pending="false" :error="clients.error.value" @retry="clients.refresh" />
          <ResourceState :pending="false" :error="plans.error.value" @retry="plans.refresh" />
        </template>
        <button class="primary" type="submit" :disabled="previewAction.busy.value">{{ previewAction.busy.value ? t('receivingArchive') : t('previewImport') }}</button>
      </form>
    </section>

    <section class="admin-surface">
      <h2>{{ t('recentImports') }}</h2>
      <ResourceState :pending="history.pending.value && !history.data.value" :error="history.error.value" @retry="history.refresh">
        <DataTable v-if="history.data.value?.length" :label="t('cpanelImports')" compact :rows="history.data.value" v-slot="{ rows }">
          <thead role="rowgroup"><tr role="row"><th role="columnheader">{{ t('requested') }}</th><th role="columnheader">{{ t('account') }}</th><th role="columnheader">{{ t('status') }}</th><th role="columnheader">{{ t('actions') }}</th></tr></thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="row in rows" :key="row.preview.id">
              <td role="cell" :data-label="t('requested')">{{ formatDate(row.preview.created_at) }}</td>
              <td role="cell" :data-label="t('account')">{{ row.report?.username ?? '—' }}</td>
              <td role="cell" :data-label="t('status')">{{ row.run ? adminStatus(row.run.status) : row.report?.conflicts.length ? t('conflicts') : row.preview.status === 'ok' ? t('readyForReview') : adminStatus(row.preview.status) }}</td>
              <td role="cell" :data-label="t('actions')">
                <button type="button" :aria-pressed="selectedId === row.preview.id" @click="selectedId = row.preview.id">{{ t('review') }}</button>
                <button v-if="row.run" type="button" @click="showJob(row.run)">{{ t('viewProgress') }}</button>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <p v-else class="muted">{{ t('noCpanelPreviewsYet') }}</p>
      </ResourceState>
    </section>

    <section v-if="selected" class="admin-surface" aria-labelledby="cpanel-preview">
      <h2 id="cpanel-preview">{{ t('dryRunReport') }}</h2>
      <p v-if="selected.preview.error" role="alert">{{ selected.preview.error }}</p>
      <p v-else-if="!report" role="status">{{ t('inspectingTheArchive') }}</p>
      <template v-else>
        <p>{{ t('usernameFileEntriesHomeEntriesValuePhp', { username: report.username, file_entries: report.file_entries, value: size(report.file_bytes) }) }} {{ report.php_version ?? t('unavailable4') }}</p>
        <p>{{ t('filesOutsideWebsiteDocumentRootsArePlacedIn') }} <code>{{ t('cpanelHome') }}</code> {{ t('withinTheAccount') }}</p>
        <DataTable v-if="report.sites.length" :label="t('websiteMapping')" compact>
          <thead role="rowgroup"><tr role="row"><th role="columnheader">{{ t('website') }}</th><th role="columnheader">{{ t('archiveDocumentRoot') }}</th><th role="columnheader">{{ t('sourcePhp') }}</th><th role="columnheader">{{ t('apacheAccess') }}</th></tr></thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="site in report.sites" :key="site.domain">
              <td role="cell" :data-label="t('website')">{{ site.domain }}<small v-if="site.aliases.length"> · {{ site.aliases.join(', ') }}</small></td>
              <td role="cell" :data-label="t('archiveDocumentRoot')">{{ site.docroot }}</td><td role="cell" :data-label="t('sourcePhp')">{{ site.php ?? t('default2') }}</td>
              <td role="cell" :data-label="t('apacheAccess')">
                <p v-if="site.access?.denied?.length">{{ t('denyAccessToValue', { value: site.access.denied.join(', ') }) }}</p>
                <p v-if="site.access?.basic?.length">{{ t('requireAPasswordForValue', { value: site.access.basic.join(', ') }) }}</p>
                <template v-if="site.access?.manual_review">
                  <p v-if="selected.run?.status !== 'ok' || selected.apache_holds?.includes(site.domain)">{{ t('websiteAccessIsBlockedUntilAnAdministratorAcknowledgesThe') }}</p>
                  <p v-else>{{ t('apacheRestrictionsAcknowledged') }}</p>
                  <label v-if="!selected.run || selected.run.status === 'failed' || selected.apache_holds?.includes(site.domain)">
                    <input v-model="acknowledged" type="checkbox" :value="site.domain" :disabled="runAction.busy.value || running(selected.run?.status)">
                    {{ t('iReviewedTheSourceAccessRestrictionsAndApproveMaking', { domain: site.domain }) }}
                  </label>
                </template>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <DataTable v-if="report.databases.length" :label="t('mysqlMapping')" compact>
          <thead role="rowgroup"><tr role="row"><th role="columnheader">{{ t('sourceDatabase') }}</th><th role="columnheader">{{ t('targetDatabase') }}</th><th role="columnheader">{{ t('localLogin') }}</th><th role="columnheader">{{ t('privileges') }}</th></tr></thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="database in report.databases" :key="database.source">
              <td role="cell" :data-label="t('sourceDatabase')">{{ database.source }}<small v-if="database.source_user"> · {{ database.source_user }}</small></td>
              <td role="cell" :data-label="t('targetDatabase')">{{ database.name }}</td><td role="cell" :data-label="t('localLogin')">{{ database.db_user }}</td>
              <td role="cell" :data-label="t('privileges')">{{ database.privileges?.join(', ') ?? t('newPreviewRequired') }}</td>
            </tr>
          </tbody>
        </DataTable>
        <p v-if="report.databases.length">{{ t('setNewPasswordsInDatabasesAfterTheImportAnd') }}</p>
        <template v-if="report.services?.mail?.length">
          <h3>{{ t('mail') }}</h3>
          <p v-if="!report.mail_enabled">{{ t('mailHostingIsDisabledOnThisServer') }}</p>
          <div v-for="domain in report.services.mail" :key="domain.domain">
            <h4>{{ domain.domain }}</h4>
            <DataTable v-if="domain.mailboxes.length" :label="t('mailboxesForDomain', { domain: domain.domain })" compact>
              <thead role="rowgroup"><tr role="row"><th role="columnheader">{{ t('mailbox') }}</th><th role="columnheader">{{ t('messages') }}</th><th role="columnheader">{{ t('quota') }}</th><th role="columnheader">{{ t('password') }}</th><th role="columnheader">{{ t('autoresponder') }}</th></tr></thead>
              <tbody role="rowgroup">
                <tr role="row" v-for="box in domain.mailboxes" :key="box.local">
                  <td role="cell" :data-label="t('mailbox')">{{ box.local }}</td><td role="cell" :data-label="t('messages')">{{ box.messages }}</td><td role="cell" :data-label="t('quota')">{{ box.quota_mb }} MiB</td>
                  <td role="cell" :data-label="t('password')">{{ box.reset_password ? t('resetRequired') : t('retained') }}</td>
                  <td role="cell" :data-label="t('autoresponder')">
                    {{ autoresponderStatus(box) }}
                    <small v-if="box.autoresponder?.schedule_known">
                      {{ t('valueToValue2', { value: scheduleBound(box.autoresponder.start, t('immediate')), value2: scheduleBound(box.autoresponder.stop, t('noEnd')) }) }}
                    </small>
                    <small v-else-if="box.autoresponder">{{ t('sourceScheduleUnavailable') }}</small>
                  </td>
                </tr>
              </tbody>
            </DataTable>
            <ul v-if="domain.forwarders.length || domain.catch_all">
              <li v-for="rule in domain.forwarders" :key="rule.local">{{ rule.local }} → {{ rule.destination }}</li>
              <li v-if="domain.catch_all">{{ t('catchAllCatchAll', { catch_all: domain.catch_all }) }}</li>
            </ul>
          </div>
        </template>
        <template v-if="report.services?.dns?.length">
          <h3>DNS</h3>
          <p v-if="!report.dns_enabled">{{ t('hostedDnsIsDisabledReviewTheseRecordsForManual') }}</p>
          <div v-for="zone in report.services.dns" :key="zone.domain">
            <h4>{{ zone.domain }}</h4>
            <p v-if="zone.manual_review !== false && (selected.run?.status !== 'ok' || selected.dns_holds?.[zone.domain])">{{ t('publicationIsHeldUntilAnAdministratorReviewsTheSource') }}</p>
            <DataTable v-if="zone.records.length" :label="t('dnsRecordsForDomain', { domain: zone.domain })" compact>
              <thead role="rowgroup"><tr role="row"><th role="columnheader">{{ t('name') }}</th><th role="columnheader">{{ t('type') }}</th><th role="columnheader">TTL</th><th role="columnheader">{{ t('value') }}</th></tr></thead>
              <tbody role="rowgroup">
                <tr role="row" v-for="record in zone.records" :key="`${record.name}:${record.type}:${record.value}`">
                  <td role="cell" :data-label="t('name')">{{ record.name }}</td><td role="cell" :data-label="t('type')">{{ record.type }}</td><td role="cell" data-label="TTL">{{ record.ttl }}</td><td role="cell" :data-label="t('value')">{{ record.value }}</td>
                </tr>
              </tbody>
            </DataTable>
          </div>
        </template>
        <template v-if="Object.keys(selected.dns_holds ?? {}).length">
          <h3>{{ t('dnsPublicationOnHold') }}</h3>
          <div v-for="(siteId, domain) in selected.dns_holds" :key="domain">
            <button type="button" :aria-expanded="reviewDns === domain" @click="reviewDns = reviewDns === domain ? undefined : domain">{{ t('reviewDomain', { domain }) }}</button>
            <template v-if="reviewDns === domain">
              <p>{{ t('confirmTheDelegationAndAnyParentDsRecordsBefore') }}</p>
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
          <h3>{{ t('scheduledJobs') }}</h3>
          <ul>
            <li v-for="job in report.services.cron" :key="job.line"><code>{{ job.schedule }} {{ job.php ? 'php ' : '' }}{{ job.path }}</code></li>
          </ul>
        </template>
        <template v-if="report.services?.certificates?.length">
          <h3>{{ t('customTlsCertificates') }}</h3>
          <ul><li v-for="domain in report.services.certificates" :key="domain">{{ domain }}</li></ul>
        </template>
        <template v-if="report.services?.needs_certificate?.length">
          <h3>{{ t('needsCertificate') }}</h3>
          <p>{{ t('standardAcmeIssuanceWillBeQueuedForValue', { value: report.services.needs_certificate.join(', ') }) }}</p>
        </template>
        <template v-if="report.conflicts.length">
          <h3>{{ t('conflictsToResolve') }}</h3>
          <ul><li v-for="conflict in report.conflicts" :key="conflict">{{ conflict }}</li></ul>
        </template>
        <template v-if="report.unsupported.length || report.skipped_links">
          <h3>{{ t('skippedOrChanged') }}</h3>
          <ul>
            <li v-for="item in report.unsupported" :key="item">{{ item }}</li>
            <li v-if="report.skipped_links">{{ t('skippedLinksLinksOutsideAMappedFileTreeOr', { skipped_links: report.skipped_links }) }}</li>
          </ul>
        </template>
        <button v-if="canRun && (!selected.run || selected.run.status === 'failed' || selected.run.status === 'ok' && canReleaseApache)" type="button" class="primary" :disabled="runAction.busy.value" @click="run">
          {{ selected.run?.status === 'ok' ? t('activateAcknowledgedSites') : selected.run ? t('resumeImport') : t('startImport') }}
        </button>
        <p v-if="selected.run?.error" role="alert">{{ selected.run.error }}</p>
        <template v-if="selected.final_report">
          <h3>{{ selected.run?.status === 'ok' ? t('finalReport') : t('importResultsSoFar') }}</h3>
          <ul v-if="selected.final_report.applied.length">
            <li v-for="item in selected.final_report.applied" :key="item">{{ item }}</li>
          </ul>
          <template v-if="selected.final_report.skipped.length">
            <h4>{{ t('skippedOrChanged') }}</h4>
            <ul><li v-for="item in selected.final_report.skipped" :key="item">{{ item }}</li></ul>
          </template>
          <p v-else>{{ t('noSkippedItems') }}</p>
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
