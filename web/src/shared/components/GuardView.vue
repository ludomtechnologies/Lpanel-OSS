<script setup lang="ts">
import { computed, inject, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { guardFindingsKey, useGuardApi, type GuardAction, type GuardFinding, type GuardPolicy } from '../api/guard'
import { useConfirmation } from '../confirmation'
import { formatDate, useAction, useResource } from '../resource'
import { useToasts } from '../toasts'
import ConfirmDialog from './ConfirmDialog.vue'
import DataTable from './DataTable.vue'
import EmptyState from './EmptyState.vue'
import PageHeader from './PageHeader.vue'
import PanelCard from './PanelCard.vue'
import ResourceState from './PanelResourceState.vue'
import RowActions from './RowActions.vue'
import StatusPill from './StatusPill.vue'

const api = useGuardApi()
const route = useRoute()
const flagFindings = inject(guardFindingsKey, () => undefined)
const toast = useToasts()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const { busy, run } = useAction()
const { busy: saving, run: runSave } = useAction()
const requestedAccount = api.admin && typeof route?.query.account === 'string' && /^\d+$/.test(route.query.account) ? route.query.account : ''
const accountId = ref(requestedAccount)
const before = ref<string>()
const policyDraft = ref<GuardPolicy | null>(null)
const severities = ['high', 'medium', 'low'] as const
const accounts = useResource((signal) => api.accounts(undefined, signal), 'Could not load Guard accounts.')
const policy = useResource(api.policy, 'Could not load the Guard policy.')
const { data, pending, error, refresh } = useResource(
  (signal) => accountId.value ? api.findings(accountId.value, before.value, signal) : Promise.resolve(null),
  'Could not load Guard findings.',
  { keepDataOnError: true },
)
const lastScan = computed(() => data.value?.last_scan)
const scanPending = computed(() => lastScan.value?.status === 'queued' || lastScan.value?.status === 'running')
const allowList = computed(() => data.value?.allow_list ?? [])

watch(data, (page) => {
  if (page && !before.value) flagFindings(page.items.some(({ status }) => status === 'detected' || status === 'conflict'))
})

watch(accounts.data, (page) => {
  if (!accountId.value) accountId.value = page?.items[0]?.id ?? ''
})
watch(policy.data, (value) => {
  policyDraft.value = value && { ...value, quarantine: [...value.quarantine] }
})
watch(accountId, () => {
  data.value = null
  before.value = undefined
  void refresh()
})
watch([scanPending, pending, error], ([scanning, loading, failure], _old, onCleanup) => {
  if (!scanning || loading || failure) return
  const timer = globalThis.setTimeout(refresh, 3_000)
  onCleanup(() => globalThis.clearTimeout(timer))
})

function loadAccounts() {
  const current = accounts.data.value
  if (!current?.next_after) return
  void run(async (signal) => {
    const page = await api.accounts(current.next_after ?? undefined, signal)
    if (!signal.aborted) accounts.data.value = { ...page, items: [...current.items, ...page.items] }
  }, 'Could not load more accounts.')
}

function page(cursor?: string) {
  before.value = cursor
  data.value = null
  void refresh()
}

function scan() {
  if (!accountId.value || scanPending.value) return
  const id = accountId.value
  void run(async (signal) => {
    await api.scan(id, signal)
    if (signal.aborted) return
    toast.show('Guard scan queued.')
    page()
  }, 'Could not queue a Guard scan.')
}

const messages: Record<GuardAction, string> = {
  quarantine: 'Quarantine file',
  restore: 'Re-scan and restore',
  recover: 'Recover displaced entry',
  delete: 'Permanently delete',
  allow_hash: 'Allow this SHA-256',
  allow_path: 'Allow this path',
  unallow: 'Remove allow-list entry',
}

function requestAction(action: GuardAction, id: string, value: string) {
  const account = accountId.value
  const title = messages[action]
  confirmation.value = {
    title,
    message: action === 'recover'
      ? `Recover the entry displaced from ${value}? If the original path is unavailable, Guard will return it to a private folder in the account home.`
      : `${title} for ${value}?`,
    action: title,
    danger: action === 'delete',
    verification: action === 'delete' ? 'DELETE' : undefined,
    run: () => {
      if (account !== accountId.value) return
      void run(async (signal) => {
        await api.act(account, { action, id }, signal)
        if (signal.aborted) return
        toast.show('Guard action completed.')
        await refresh()
      }, 'Could not complete the Guard action.')
    },
  }
}

function savePolicy() {
  if (!policyDraft.value || !api.admin) return
  const input = { ...policyDraft.value, quarantine: [...policyDraft.value.quarantine] }
  void runSave(async (signal) => {
    policy.data.value = await api.savePolicy(input, signal)
    if (!signal.aborted) toast.show('Guard policy saved.')
  }, 'Could not save the Guard policy.')
}

function tone(severity: GuardFinding['severity']) {
  return severity === 'high' ? 'danger' : severity === 'medium' ? 'warning' : 'info'
}
</script>

<template>
  <section aria-labelledby="guard-title">
    <PageHeader title="Guard" description="Scan hosting accounts and review suspicious files." heading-id="guard-title">
      <button id="scan-account" class="primary" type="button" :disabled="!accountId || pending || busy || scanPending" @click="scan">Scan account</button>
      <template #secondary>
        <button type="button" :disabled="!accountId || pending || busy" @click="refresh">Refresh</button>
      </template>
    </PageHeader>

    <PanelCard v-if="api.admin" class="guard-card">
      <h3>Scan policy</h3>
      <ResourceState :pending="policy.pending.value" :error="policy.error.value" @retry="policy.refresh">
        <form v-if="policyDraft" @submit.prevent="savePolicy">
          <fieldset :disabled="saving">
            <label class="field"><span><input v-model="policyDraft.scheduled" type="checkbox"> Scan accounts daily</span></label>
            <label class="field"><span><input v-model="policyDraft.on_upload" type="checkbox"> Scan web files on upload</span></label>
            <fieldset class="guard-options">
              <legend>Auto-quarantine severities</legend>
              <label v-for="severity in severities" :key="severity">
                <input v-model="policyDraft.quarantine" type="checkbox" :value="severity"> {{ severity }}
              </label>
            </fieldset>
            <label class="field">Retention in days
              <input v-model.number="policyDraft.retention_days" type="number" min="1" max="365" step="1" required>
            </label>
            <button type="submit">Save policy</button>
          </fieldset>
        </form>
      </ResourceState>
    </PanelCard>

    <PanelCard class="guard-card">
      <ResourceState :pending="accounts.pending.value" :error="accounts.error.value" @retry="accounts.refresh">
        <div v-if="accounts.data.value?.items.length">
          <label class="field">Hosting account
            <select v-model="accountId" :disabled="busy">
              <option v-if="accountId && !accounts.data.value.items.some(({ id }) => id === accountId)" :value="accountId">Account {{ accountId }}</option>
              <option v-for="account in accounts.data.value.items" :key="account.id" :value="account.id">{{ account.username }}</option>
            </select>
          </label>
          <button v-if="accounts.data.value.next_after" type="button" :disabled="busy" @click="loadAccounts">Load more accounts</button>
        </div>
        <EmptyState v-else title="No hosting accounts." />
      </ResourceState>

      <div v-if="lastScan" class="scan-state" role="status">
        <span>Latest scan</span>
        <StatusPill :tone="lastScan.status === 'failed' ? 'danger' : lastScan.status === 'ok' ? 'success' : 'info'">
          {{ lastScan.status === 'ok' ? 'Complete' : lastScan.status }}
        </StatusPill>
        <span>{{ formatDate(lastScan.finished_at ?? lastScan.created_at) }}</span>
        <span v-if="lastScan.result">Scanned {{ lastScan.result.scanned }} · Skipped {{ lastScan.result.skipped }}<template v-if="lastScan.result.busy"> ({{ lastScan.result.busy }} busy)</template> · Errors {{ lastScan.result.errors }} · ClamAV {{ lastScan.result.clamav }}</span>
        <p v-if="lastScan.error" class="error">{{ lastScan.error }}</p>
      </div>
    </PanelCard>

    <ResourceState v-if="accountId" :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="data?.items.length" label="Guard findings" :rows="data.items" :search-text="item => [item.path, item.severity, item.status].join(' ')" :sort-text="item => item.path" server-page v-slot="{ rows: displayed }">
        <thead role="rowgroup">
          <tr role="row">
            <th role="columnheader" scope="col">Original path</th>
            <th role="columnheader" scope="col">Finding</th>
            <th role="columnheader" scope="col">File details</th>
            <th role="columnheader" scope="col">Actions</th>
          </tr>
        </thead>
        <tbody role="rowgroup">
          <tr v-for="finding in displayed" :key="finding.id" role="row">
            <th role="rowheader" scope="row" class="guard-wrap">
              <code><bdi>{{ finding.path }}</bdi></code>
              <div>{{ new Date(finding.detected_at * 1000).toLocaleString() }}</div>
              <div v-if="finding.recovered_path && finding.recovered_path !== finding.path">
                Recovered to <code><bdi>{{ finding.recovered_path }}</bdi></code>
              </div>
            </th>
            <td role="cell" data-label="Finding">
              <StatusPill :tone="tone(finding.severity)">{{ finding.severity }}</StatusPill>
              <span> {{ finding.status }}</span>
              <ul class="guard-rules">
                <li v-for="detection in finding.detections" :key="detection.rule">{{ detection.rule }}</li>
              </ul>
            </td>
            <td role="cell" data-label="File details" class="guard-wrap">
              UID {{ finding.uid }} · GID {{ finding.gid }} · Mode {{ finding.mode }} · {{ finding.size }} bytes
              <details><summary>SHA-256</summary><code>{{ finding.sha256 }}</code></details>
            </td>
            <td role="cell" data-label="Actions">
              <RowActions v-if="finding.status === 'detected' || finding.status === 'quarantined'" :label="`Actions for ${finding.path}`">
                <button v-if="finding.status === 'detected'" type="button" :disabled="busy" @click="requestAction('quarantine', finding.id, finding.path)">Quarantine</button>
                <template v-if="finding.status === 'quarantined'">
                  <button type="button" :disabled="busy" @click="requestAction('restore', finding.id, finding.path)">Re-scan and restore</button>
                  <button class="danger" type="button" :disabled="busy" @click="requestAction('delete', finding.id, finding.path)">Permanently delete</button>
                </template>
                <button type="button" :disabled="busy" @click="requestAction('allow_hash', finding.id, finding.sha256)">Allow SHA-256</button>
                <button type="button" :disabled="busy" @click="requestAction('allow_path', finding.id, finding.path)">Allow path</button>
              </RowActions>
              <button v-else-if="api.admin && finding.recovery_available" type="button" :disabled="busy" @click="requestAction('recover', finding.id, finding.path)">Recover displaced entry</button>
              <span v-else-if="finding.status === 'conflict'">Needs operator review</span>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else title="No Guard findings." />
      <div class="actions guard-pages" v-if="before || data?.next_before">
        <button type="button" v-if="before" :disabled="busy" @click="page()">Newest findings</button>
        <button type="button" v-if="data?.next_before" :disabled="busy" @click="page(data.next_before)">Older findings</button>
      </div>
      <PanelCard v-if="allowList.length" class="guard-card">
        <h3>Allow-list</h3>
        <ul class="guard-allow">
          <li v-for="entry in allowList" :key="entry.id" class="guard-wrap">
            {{ entry.kind }} <code><bdi>{{ entry.value }}</bdi></code>
            <button type="button" :disabled="busy" @click="requestAction('unallow', entry.id, entry.value)">Remove</button>
          </li>
        </ul>
      </PanelCard>
    </ResourceState>

    <ConfirmDialog v-if="confirmation" v-bind="confirmation" @close="closeConfirmation" @confirm="confirmAction" />
  </section>
</template>

<style scoped>
.guard-card { margin-block: var(--space-4); }
.guard-options { display: flex; flex-wrap: wrap; gap: var(--space-3); }
.guard-options legend { margin-bottom: var(--space-2); }
.guard-options label:first-letter { text-transform: uppercase; }
.scan-state { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); margin-top: var(--space-3); }
.scan-state p { flex-basis: 100%; }
.guard-wrap, .guard-rules { overflow-wrap: anywhere; }
.guard-rules { padding-inline-start: 1rem; margin-block: var(--space-1); }
.guard-pages { margin-block: var(--space-3); }
.guard-allow { padding-inline-start: 1rem; }
.guard-allow li { margin-block: var(--space-2); }
</style>
