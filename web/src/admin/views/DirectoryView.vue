<script setup lang="ts">
import AppDialog from '../../shared/components/AppDialog.vue'
import PhpCliPicker from '../../shared/components/PhpCliPicker.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import Badge from '../../shared/components/StatusPill.vue'
import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import { computed, ref, watch } from 'vue'
import { RouterLink, useRoute } from 'vue-router'

import { useAdminApi } from '../api'
import { useConfirmation } from '../../shared/confirmation'
import { formatDate, useAction, useResource } from '../resource'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import Button from '../../shared/components/AppButton.vue'
import { useToasts } from '../../shared/toasts'
import ResourceUsageTable from '../../shared/components/ResourceUsageTable.vue'

type DirectoryRow = {
  id: string | number
  cells: (string | number | null)[]
  dedicatedIp?: string | null
  dedicatedIpPending?: boolean
  twoFactorEnabled?: boolean
  resourceErrors?: string[]
}

const props = defineProps<{ section: 'clients' | 'accounts' | 'jobs' }>()
const api = useAdminApi()
const toast = useToasts()
const route = useRoute()
const selectedAccount = computed(() => props.section === 'accounts' && typeof route?.query.account === 'string' ? route.query.account : '')

const { busy: savingIp, run } = useAction()
const { busy: deletingUser, run: runDelete } = useAction()
const { busy: resettingFactor, run: runReset } = useAction()
const factorReset = ref<{ id: string; name: string }>()
const factorPassword = ref('')
const factorCode = ref('')
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const phpEdit = ref<{ id: string; username: string }>()
const ipEdit = ref<{ id: number; username: string; address: string }>()
const usageAccount = ref<{ id: number | string; username: string }>()
const usage = useResource((signal) => usageAccount.value
  ? api.resourceUsage(usageAccount.value.id, signal) : Promise.resolve(null), 'Could not load resource usage.')
watch(usageAccount, usage.refresh)
const pages = ref<(string | undefined)[]>([undefined])
const beforeId = computed(() => pages.value.at(-1))

const directories = {
  clients: { title: 'Clients', description: 'Review client registrations and verification status.', columns: ['Name', 'Client ID', 'Reseller ID', 'Email', 'Verified', 'Status', 'Joined', 'Actions'] },
  accounts: { title: 'Accounts', description: 'Review hosting accounts, their plans, and disk quotas.', columns: ['Username', 'Client ID', 'Plan ID', 'Status', 'Database usage', 'File usage', 'Disk quota', 'Quota status', 'Last verified', 'Inodes', 'Monthly bandwidth', 'Dedicated IP', 'CLI PHP', 'Resource usage'] },
  jobs: { title: 'Jobs', description: 'Track the progress and outcome of background work.', columns: ['Job', 'Kind', 'Status', 'Created', 'Finished'] },
}
const directory = computed(() => directories[props.section])
const monoColumns = new Set(['Username', 'Client ID', 'Plan ID', 'Reseller ID', 'Job'])
const counts = new Intl.NumberFormat()
const mib = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 })
const quotaResourceLabels: Record<string, string> = {
  disk: 'Disk quota',
  bandwidth: 'Bandwidth quota',
  dedicated_ip: 'Dedicated IP',
  limits: 'Account resource limits',
}
const databaseStatus = {
  unknown: 'Awaiting complete check',
  within_quota: 'Within quota',
  over_quota: 'Over quota',
}

function statusTone(value: string | number | null) {
  switch (value) {
    case 'active': case 'ok': case 'Within quota': return 'success'
    case 'disabled': case 'suspended': case 'failed': case 'Over quota': return 'danger'
    case 'deleting': case 'queued': case 'Awaiting check': case 'Awaiting complete check': return 'warning'
    case 'running': return 'info'
  }
}

const { data, pending, error, refresh } = useResource<{ next: string | null; rows: DirectoryRow[] }>(async (signal) => {
  switch (props.section) {
    case 'clients': {
      const page = await api.clients(beforeId.value, signal)
      return {
        next: page.next_before_id,
        rows: page.items.map((item) => ({
          id: item.id,
          twoFactorEnabled: item.two_factor_enabled,
          cells: [item.name, item.id, item.reseller_id, item.email, formatDate(item.email_verified_at), item.status, formatDate(item.created_at)],
        })),
      }
    }
    case 'accounts': {
      const accounts = await api.accounts(signal)
      return {
        next: null,
        rows: accounts.map((item) => ({
          id: item.id,
          dedicatedIp: item.dedicated_ip ?? null,
          resourceErrors: Object.entries(item.hosting_quota?.resource_errors ?? {}).map(([resource, message]) =>
            `${quotaResourceLabels[resource] ?? resource} — ${message}`),
          dedicatedIpPending: (item.dedicated_ip ?? null) !== (item.hosting_quota?.dedicated_ip ?? null),
          cells: [
            item.username, item.owner_user_id, item.plan_id, item.status,
            item.database_quota ? `${mib.format(item.database_quota.database_bytes / 2 ** 20)} MiB${item.database_quota.database_complete ? '' : ' (partial)'}` : null,
            item.database_quota?.file_bytes == null ? null : `${mib.format(item.database_quota.file_bytes / 2 ** 20)} MiB`,
            item.database_quota ? `${mib.format(item.database_quota.disk_mb)} MiB` : null,
            item.database_quota ? databaseStatus[item.database_quota.status] : 'Awaiting check',
            formatDate(item.database_quota?.last_verified_at ?? null),
            item.hosting_quota
              ? `${item.hosting_quota.inodes == null ? 'Unavailable' : counts.format(item.hosting_quota.inodes)} / ${item.hosting_quota.inode_limit == null ? 'Unlimited' : counts.format(item.hosting_quota.inode_limit)}`
              : 'Awaiting check',
            item.hosting_quota?.resource_errors?.bandwidth
              ? 'Unavailable'
              : item.hosting_quota
                ? `${mib.format(item.hosting_quota.bandwidth_bytes / 10 ** 9)} / ${item.hosting_quota.bandwidth_gb} GB · ${item.hosting_quota.bandwidth_month}${item.hosting_quota.bandwidth_blocked ? ' · Paused' : ''}`
                : 'Awaiting check',
            item.dedicated_ip ?? null,
          ],
        })),
      }
    }
    case 'jobs': {
      const page = await api.jobs(beforeId.value, signal)
      return {
        next: page.next_before_id,
        rows: page.items.map((item) => ({
          id: item.id,
          cells: [`#${item.id}`, item.kind, item.status, formatDate(item.created_at), formatDate(item.finished_at)],
        })),
      }
    }
  }
}, 'Could not load this list.')
const visibleRows = computed(() => data.value?.rows.filter(({ id }) => !selectedAccount.value || selectedAccount.value === String(id)) ?? [])


watch(() => props.section, () => {
  closeConfirmation()
  ipEdit.value = undefined
  phpEdit.value = undefined
  closeFactorReset()
  usageAccount.value = undefined
  pages.value = [undefined]
  void refresh()
})

function closeFactorReset() {
  factorReset.value = undefined
  factorPassword.value = ''
  factorCode.value = ''
}

function resetTwoFactor() {
  const target = factorReset.value
  if (!target) return
  void runReset(async (signal) => {
    const credentials = { password: factorPassword.value, code: factorCode.value.trim() }
    factorPassword.value = ''
    factorCode.value = ''
    await api.resetClientTwoFactor(target.id, credentials, signal)
    if (signal.aborted) return
    closeFactorReset()
    toast.show('Client two-factor sign-in reset.')
    await refresh()
  }, 'Could not reset the client’s two-factor sign-in.')
}

function confirmDeleteUser(id: string, name: string) {
  confirmation.value = {
    title: 'Delete client?',
    message: `Permanently delete ${name} (user #${id}) and revoke their panel credentials?`,
    action: 'Delete client',
    danger: true,
    verification: 'DELETE',
    run: () => void runDelete(async (signal) => {
      await api.deleteUser(id, signal)
      if (!signal.aborted && props.section === 'clients') await refresh()
    }, 'Could not delete the client.'),
  }
}

function saveIp() {
  const edit = ipEdit.value
  if (!edit) return
  void run(async (signal) => {
    await api.setDedicatedIp(edit.id, edit.address.trim() || null, signal)
    if (signal.aborted) return
    ipEdit.value = undefined
    await refresh()
  }, 'Could not save the dedicated IP.')
}

function goTo(next: string | null) {
  if (next === null) pages.value.pop()
  else pages.value.push(next)
  void refresh()
}
</script>

<template>
  <section>
    <PageHeader :title="directory.title" :description="directory.description">
      <button class="primary" type="button" :disabled="pending" @click="refresh">Refresh</button>
    </PageHeader>
    <form v-if="section === 'accounts' && ipEdit" class="panel-actions" @submit.prevent="saveIp">
      <label class="field">Dedicated IP for {{ ipEdit.username }}
        <input v-model="ipEdit.address" maxlength="45" placeholder="Leave blank to release">
      </label>
      <button class="primary" type="submit" :disabled="savingIp">Save IP</button>
      <button type="button" :disabled="savingIp" @click="ipEdit = undefined">Cancel</button>
    </form>
    <p v-if="selectedAccount" class="actions">Account #{{ selectedAccount }} <RouterLink :to="{ name: 'accounts' }">Show all accounts</RouterLink></p>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="visibleRows.length" :label="directory.title" :rows="visibleRows" :search-text="row => row.cells.join(' ')" :sort-text="row => String(row.cells[0])" :server-page="section !== 'accounts'" v-slot="{ rows: displayed }">
        <thead role="rowgroup">
          <tr role="row"><th role="columnheader" v-for="column in directory.columns" :key="column" scope="col">{{ column }}</th></tr>
        </thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="row in displayed" :key="row.id">
            <td role="cell" v-for="(cell, index) in row.cells" :key="index" :data-label="directory.columns[index]" :class="{ mono: monoColumns.has(directory.columns[index]) }">
              <RouterLink v-if="section === 'jobs' && index === 0" :to="{ name: 'job', params: { id: row.id } }">
                {{ cell }}
              </RouterLink>
              <Badge
                v-else-if="directory.columns[index] === 'Status' || directory.columns[index] === 'Quota status'"
                :tone="statusTone(cell)"
              >{{ cell ?? '—' }}</Badge>
              <template v-else-if="section === 'accounts' && typeof row.id === 'number' && 'dedicatedIp' in row && directory.columns[index] === 'Dedicated IP'">
                <span v-if="cell" class="mono">{{ cell }} </span>
                <small v-if="'dedicatedIpPending' in row && row.dedicatedIpPending">Pending apply </small>
                <button type="button" :disabled="savingIp || Boolean(ipEdit) || row.cells[3] === 'deleting'" @click="ipEdit = { id: row.id, username: String(row.cells[0]), address: typeof row.dedicatedIp === 'string' ? row.dedicatedIp : '' }">
                  {{ row.dedicatedIp ? 'Edit IP' : 'Assign IP' }}
                </button>
              </template>
              <template v-else>{{ cell ?? '—' }}</template>
            </td>
            <td v-if="section === 'accounts'" role="cell" data-label="CLI PHP">
              <button type="button" :disabled="row.cells[3] === 'deleting'"
                @click="phpEdit = { id: String(row.id), username: String(row.cells[0]) }">CLI PHP</button>
            </td>
            <td v-if="section === 'accounts'" role="cell" data-label="Resource usage">
              <button type="button" :disabled="row.cells[3] === 'deleting'"
                @click="usageAccount = { id: row.id, username: String(row.cells[0]) }">View usage</button>
              <ul v-if="row.resourceErrors?.length">
                <li v-for="message in row.resourceErrors" :key="message">{{ message }}</li>
              </ul>
            </td>
            <td v-if="section === 'clients' && typeof row.id === 'string'" role="cell" data-label="Actions">
              <button v-if="row.twoFactorEnabled" type="button" :disabled="pending || resettingFactor"
                @click="factorReset = { id: row.id, name: String(row.cells[0]) }">Reset 2FA</button>
              <button class="danger" type="button" :disabled="deletingUser || pending" @click="confirmDeleteUser(row.id, String(row.cells[0]))">Delete</button>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else title="No results." />
    </ResourceState>
    <nav v-if="pages.length > 1 || data?.next != null" class="actions pagination" aria-label="List pages">
      <button type="button" :disabled="pending || pages.length === 1" @click="goTo(null)">Previous</button>
      <span>Page {{ pages.length }}</span>
      <button type="button" :disabled="pending || data?.next == null" @click="data?.next != null && goTo(data.next)">Next</button>
    </nav>
    <AppDialog v-if="phpEdit" :label="`CLI PHP for ${phpEdit.username}`" close-button @close="phpEdit = undefined">
      <p><strong>{{ phpEdit.username }}</strong></p>
      <PhpCliPicker :key="phpEdit.id" :load="signal => api.cliPhp(phpEdit!.id, signal)"
        :save="(version, signal) => api.setCliPhp(phpEdit!.id, version, signal)" />
    </AppDialog>
    <AppDialog v-if="factorReset" :label="`Reset two-factor sign-in for ${factorReset.name}`" @close="closeFactorReset">
      <h3>Reset two-factor sign-in for {{ factorReset.name }}?</h3>
      <p>This revokes the client’s sessions, API keys, recovery codes and remembered browsers.</p>
      <form method="post" @submit.prevent="resetTwoFactor">
        <label class="field">Your administrator password
          <input v-model="factorPassword" type="password" autocomplete="current-password" required maxlength="1024">
        </label>
        <label class="field">Your authenticator code
          <input v-model="factorCode" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required>
        </label>
        <div class="actions">
          <Button variant="danger" type="submit" :loading="resettingFactor">Reset two-factor sign-in</Button>
          <Button type="button" :disabled="resettingFactor" @click="closeFactorReset">Cancel</Button>
        </div>
      </form>
    </AppDialog>
    <AppDialog v-if="usageAccount" :label="`Resource usage for ${usageAccount.username}`" close-button @close="usageAccount = undefined">
      <button type="button" :disabled="usage.pending.value" @click="usage.refresh">Refresh</button>
      <ResourceState :pending="usage.pending.value" :error="usage.error.value" @retry="usage.refresh">
        <ResourceUsageTable v-if="usage.data.value" :usage="usage.data.value" />
      </ResourceState>
    </AppDialog>
    <ConfirmDialog v-if="confirmation" v-bind="confirmation" @close="closeConfirmation" @confirm="confirmAction" />
  </section>
</template>
