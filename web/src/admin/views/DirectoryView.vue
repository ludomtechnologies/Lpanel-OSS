<script setup lang="ts">
import { adminStatus } from '../status'
import { formatNumber } from '../../shared/format'
import { t } from '../../shared/i18n'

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
  ? api.resourceUsage(usageAccount.value.id, signal) : Promise.resolve(null), () => t('couldNotLoadResourceUsage'))
watch(usageAccount, usage.refresh)
const pages = ref<(string | undefined)[]>([undefined])
const beforeId = computed(() => pages.value.at(-1))

const directories = computed(() => ({
  clients: { title: t('clients'), description: t('reviewClientRegistrationsAndVerificationStatus'), columnKeys: ['name', 'clientId', 'resellerId', 'email', 'verified', 'status', 'joined', 'actions'] },
  accounts: { title: t('accounts'), description: t('reviewHostingAccountsTheirPlansAndDiskQuotas'), columnKeys: ['username', 'clientId', 'planId', 'status', 'databaseUsage', 'fileUsage', 'diskQuota', 'quotaStatus', 'lastVerified', 'inodes', 'monthlyBandwidth', 'dedicatedIp', 'cliPhp', 'resourceUsage'] },
  jobs: { title: t('jobs'), description: t('trackTheProgressAndOutcomeOfBackgroundWork'), columnKeys: ['job', 'kind', 'status', 'created', 'finished'] },
} as const))
const directory = computed(() => directories.value[props.section])
const monoColumns = new Set<string>(['username', 'clientId', 'planId', 'resellerId', 'job'])
const mib = (value: number) => formatNumber(value, { maximumFractionDigits: 2 })
const quotaResourceLabels: Record<string, string> = {
  get disk() { return t('diskQuota') },
  get bandwidth() { return t('bandwidthQuota') },
  get dedicated_ip() { return t('dedicatedIp') },
  get limits() { return t('accountResourceLimits') },
}
const quotaStatus = {
  unknown: 'awaitingCompleteCheck', within_quota: 'withinQuota', over_quota: 'overQuota', unchecked: 'awaitingCheck',
} as const

function displayCell(column: string | undefined, value: string | number | null) {
  if (column === 'quotaStatus' && typeof value === 'string' && Object.hasOwn(quotaStatus, value)) {
    return t(quotaStatus[value as keyof typeof quotaStatus])
  }
  return column === 'status' && typeof value === 'string' ? adminStatus(value) : value
}

function statusTone(value: string | number | null) {
  switch (value) {
    case 'active': case 'ok': case 'within_quota': return 'success'
    case 'disabled': case 'suspended': case 'failed': case 'over_quota': return 'danger'
    case 'deleting': case 'queued': case 'unchecked': case 'unknown': return 'warning'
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
            item.database_quota ? `${mib(item.database_quota.database_bytes / 2 ** 20)} MiB${item.database_quota.database_complete ? '' : t('partial')}` : null,
            item.database_quota?.file_bytes == null ? null : `${mib(item.database_quota.file_bytes / 2 ** 20)} MiB`,
            item.database_quota ? `${mib(item.database_quota.disk_mb)} MiB` : null,
            item.database_quota?.status ?? 'unchecked',
            formatDate(item.database_quota?.last_verified_at ?? null),
            item.hosting_quota
              ? `${item.hosting_quota.inodes == null ? t('unavailable') : formatNumber(item.hosting_quota.inodes)} / ${item.hosting_quota.inode_limit == null ? t('unlimited') : formatNumber(item.hosting_quota.inode_limit)}`
              : t('awaitingCheck'),
            item.hosting_quota?.resource_errors?.bandwidth
              ? t('unavailable')
              : item.hosting_quota
                ? `${mib(item.hosting_quota.bandwidth_bytes / 10 ** 9)} / ${item.hosting_quota.bandwidth_gb} GB · ${item.hosting_quota.bandwidth_month}${item.hosting_quota.bandwidth_blocked ? t('paused') : ''}`
                : t('awaitingCheck'),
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
}, () => t('couldNotLoadThisList'))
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
    toast.show(t('clientTwoFactorSignInReset'))
    await refresh()
  }, t('couldNotResetTheClientsTwoFactorSignIn'))
}

function confirmDeleteUser(id: string, name: string) {
  confirmation.value = {
    title: t('deleteClient'),
    message: t('permanentlyDeleteNameUserIdAndRevokeTheirPanel', { name, id }),
    action: t('deleteClient2'),
    danger: true,
    verification: 'DELETE',
    run: () => void runDelete(async (signal) => {
      await api.deleteUser(id, signal)
      if (!signal.aborted && props.section === 'clients') await refresh()
    }, t('couldNotDeleteTheClient')),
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
  }, t('couldNotSaveTheDedicatedIp'))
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
      <button class="primary" type="button" :disabled="pending" @click="refresh">{{ t('refresh') }}</button>
    </PageHeader>
    <form v-if="section === 'accounts' && ipEdit" class="panel-actions" @submit.prevent="saveIp">
      <label class="field">{{ t('dedicatedIpForUsername', { username: ipEdit.username }) }}
        <input v-model="ipEdit.address" maxlength="45" :placeholder="t('leaveBlankToRelease')">
      </label>
      <button class="primary" type="submit" :disabled="savingIp">{{ t('saveIp') }}</button>
      <button type="button" :disabled="savingIp" @click="ipEdit = undefined">{{ t('cancel') }}</button>
    </form>
    <p v-if="selectedAccount" class="actions">{{ t('accountSelectedaccount', { selectedAccount }) }} <RouterLink :to="{ name: 'accounts' }">{{ t('showAllAccounts') }}</RouterLink></p>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="visibleRows.length" :label="directory.title" :rows="visibleRows" :search-text="row => row.cells.map((cell, index) => displayCell(directory.columnKeys[index], cell)).join(' ')" :sort-text="row => String(row.cells[0])" :server-page="section !== 'accounts'" v-slot="{ rows: displayed }">
        <thead role="rowgroup">
          <tr role="row"><th role="columnheader" v-for="column in directory.columnKeys" :key="column" scope="col">{{ t(column) }}</th></tr>
        </thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="row in displayed" :key="row.id">
            <td role="cell" v-for="(cell, index) in row.cells" :key="index" :data-label="t(directory.columnKeys[index]!)" :class="{ mono: monoColumns.has(directory.columnKeys[index]) }">
              <RouterLink v-if="section === 'jobs' && index === 0" :to="{ name: 'job', params: { id: row.id } }">
                {{ cell }}
              </RouterLink>
              <Badge
                v-else-if="directory.columnKeys[index] === 'status' || directory.columnKeys[index] === 'quotaStatus'"
                :tone="statusTone(cell)"
              >{{ displayCell(directory.columnKeys[index], cell) ?? '—' }}</Badge>
              <template v-else-if="section === 'accounts' && typeof row.id === 'number' && 'dedicatedIp' in row && directory.columnKeys[index] === 'dedicatedIp'">
                <span v-if="cell" class="mono">{{ cell }} </span>
                <small v-if="'dedicatedIpPending' in row && row.dedicatedIpPending">{{ t('pendingApply') }} </small>
                <button type="button" :disabled="savingIp || Boolean(ipEdit) || row.cells[3] === 'deleting'" @click="ipEdit = { id: row.id, username: String(row.cells[0]), address: typeof row.dedicatedIp === 'string' ? row.dedicatedIp : '' }">
                  {{ row.dedicatedIp ? t('editIp') : t('assignIp') }}
                </button>
              </template>
              <template v-else>{{ cell ?? '—' }}</template>
            </td>
            <td v-if="section === 'accounts'" role="cell" :data-label="t('cliPhp')">
              <button type="button" :disabled="row.cells[3] === 'deleting'"
                @click="phpEdit = { id: String(row.id), username: String(row.cells[0]) }">{{ t('cliPhp') }}</button>
            </td>
            <td v-if="section === 'accounts'" role="cell" :data-label="t('resourceUsage')">
              <button type="button" :disabled="row.cells[3] === 'deleting'"
                @click="usageAccount = { id: row.id, username: String(row.cells[0]) }">{{ t('viewUsage') }}</button>
              <ul v-if="row.resourceErrors?.length">
                <li v-for="message in row.resourceErrors" :key="message">{{ message }}</li>
              </ul>
            </td>
            <td v-if="section === 'clients' && typeof row.id === 'string'" role="cell" :data-label="t('actions')">
              <button v-if="row.twoFactorEnabled" type="button" :disabled="pending || resettingFactor"
                @click="factorReset = { id: row.id, name: String(row.cells[0]) }">{{ t('reset2fa') }}</button>
              <button class="danger" type="button" :disabled="deletingUser || pending" @click="confirmDeleteUser(row.id, String(row.cells[0]))">{{ t('delete') }}</button>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else :title="t('noResults')" />
    </ResourceState>
    <nav v-if="pages.length > 1 || data?.next != null" class="actions pagination" :aria-label="t('listPages')">
      <button type="button" :disabled="pending || pages.length === 1" @click="goTo(null)">{{ t('previous') }}</button>
      <span>{{ t('pageLength', { length: pages.length }) }}</span>
      <button type="button" :disabled="pending || data?.next == null" @click="data?.next != null && goTo(data.next)">{{ t('next') }}</button>
    </nav>
    <AppDialog v-if="phpEdit" :label="t('cliPhpForUsername', { username: phpEdit.username })" close-button @close="phpEdit = undefined">
      <p><strong>{{ phpEdit.username }}</strong></p>
      <PhpCliPicker :key="phpEdit.id" :load="signal => api.cliPhp(phpEdit!.id, signal)"
        :save="(version, signal) => api.setCliPhp(phpEdit!.id, version, signal)" />
    </AppDialog>
    <AppDialog v-if="factorReset" :label="t('resetTwoFactorSignInForName', { name: factorReset.name })" @close="closeFactorReset">
      <h3>{{ t('resetTwoFactorSignInForName2', { name: factorReset.name }) }}</h3>
      <p>{{ t('thisRevokesTheClientsSessionsApiKeysRecoveryCodes') }}</p>
      <form method="post" @submit.prevent="resetTwoFactor">
        <label class="field">{{ t('yourAdministratorPassword') }}
          <input v-model="factorPassword" type="password" autocomplete="current-password" required maxlength="1024">
        </label>
        <label class="field">{{ t('yourAuthenticatorCode') }}
          <input v-model="factorCode" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required>
        </label>
        <div class="actions">
          <Button variant="danger" type="submit" :loading="resettingFactor">{{ t('resetTwoFactorSignIn') }}</Button>
          <Button type="button" :disabled="resettingFactor" @click="closeFactorReset">{{ t('cancel') }}</Button>
        </div>
      </form>
    </AppDialog>
    <AppDialog v-if="usageAccount" :label="t('resourceUsageForUsername', { username: usageAccount.username })" close-button @close="usageAccount = undefined">
      <button type="button" :disabled="usage.pending.value" @click="usage.refresh">{{ t('refresh') }}</button>
      <ResourceState :pending="usage.pending.value" :error="usage.error.value" @retry="usage.refresh">
        <ResourceUsageTable v-if="usage.data.value" :usage="usage.data.value" />
      </ResourceState>
    </AppDialog>
    <ConfirmDialog v-if="confirmation" v-bind="confirmation" @close="closeConfirmation" @confirm="confirmAction" />
  </section>
</template>
