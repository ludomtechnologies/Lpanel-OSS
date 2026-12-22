<script setup lang="ts">
import { formatNumber } from '../../shared/format'
import { t } from '../../shared/i18n'
import { ArrowUpRight, Package, RefreshCw } from '@lucide/vue'
import { computed, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'

import Badge from '../../shared/components/StatusPill.vue'
import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import Card from '../../shared/components/PanelCard.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import GettingStarted from '../../shared/components/GettingStarted.vue'
import { useSessionStore } from '../../shared/session'
import { clientChecklist, clientTasks } from '../tasks'
import PageHeader from '../../shared/components/PageHeader.vue'
import UsageBar from '../../shared/components/UsageBar.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { formatDate, useAction, useResource } from '../../shared/resource'
import { siteRoute } from '../site-tabs'
import { useClientApi, type ClientSchema } from '../api'

const api = useClientApi()
const { data, pending, error, refresh } = useResource(api.accounts, t('couldNotLoadYourHostingAccounts'))
const sites = useResource(api.sites, t('couldNotLoadYourSites'))
const session = useSessionStore()
const email = useResource(api.mail, t('couldNotCheckEmailSetup'))
const backups = useResource(api.backups, t('couldNotCheckTheFirstBackup'))
const readySites = computed(() => sites.data.value?.filter((site) => !site.pending_action))
const connection = useResource(async (signal) => {
  const site = readySites.value?.[0]
  return site ? api.domainConnection(site.id, signal) : null
}, t('couldNotCheckTheDomain'))
watch(readySites, connection.refresh)
const checklist = computed(() => clientChecklist({
  site: readySites.value && readySites.value.length > 0,
  domain: readySites.value?.length === 0 ? false : connection.data.value?.status === 'unavailable' || !connection.data.value
    ? undefined : connection.data.value.status === 'connected',
  https: readySites.value?.some(({ ssl_enabled }) => ssl_enabled),
  email: email.data.value?.domains.some(({ state, mailboxes }) => state === 'applied' && mailboxes.length > 0),
  backup: backups.data.value?.some(({ backups }) => backups.some(({ status, size_bytes }) => status === 'ok' && Boolean(size_bytes))),
}))
function refreshHome() {
  void refresh()
  void sites.refresh()
  void email.refresh()
  void backups.refresh()
}
const sitePreview = computed(() => sites.data.value?.slice(0, 5).map((site) => {
  const account = data.value?.find(({ id }) => id === site.account_id)
  if (site.pending_action) return { ...site, label: t('changePending'), tone: 'warning' as const }
  if (account && account.status !== 'active') return { ...site, label: t('inactiveAccount'), tone: 'warning' as const }
  return { ...site, label: site.ssl_enabled ? t('secureBrowsingIsOn') : t('setUpSecureBrowsing'), tone: site.ssl_enabled ? 'success' as const : 'warning' as const }
}))
const statuses = { get active() { return t('active') }, get suspended() { return t('suspended') }, get deleting() { return t('deletionPending') } }
const { busy: checking, run } = useAction()
const retained = ref<{ accountId: number; trees: ClientSchema['RetainedTree'][] }>()
const removing = ref<{ accountId: number; treeId: string }>()

function retainedSize(bytes: number | null) {
  if (bytes === null) return t('sizeUnavailable')
  return bytes < 2 ** 20 ? `${formatNumber(bytes / 2 ** 10, { maximumFractionDigits: 2 })} KiB` : `${formatNumber(bytes / 2 ** 20, { maximumFractionDigits: 2 })} MiB`
}

function checkUsage(id: number) {
  void run(async (signal) => {
    await api.refreshDatabaseQuota(id, signal)
    if (!signal.aborted) await refresh()
  }, t('couldNotCheckDiskUsage'))
}

function showRetained(id: number) {
  void run(async (signal) => {
    const trees = await api.retainedAppFiles(id, signal)
    if (signal.aborted) return
    removing.value = undefined
    retained.value = { accountId: id, trees }
  }, t('couldNotLoadRetainedAppFiles'))
}

function removeRetained() {
  const selection = removing.value
  if (!selection) return
  const { accountId: id, treeId } = selection
  removing.value = undefined
  void run(async (signal) => {
    await api.deleteRetainedAppFiles(id, treeId, signal)
    if (signal.aborted) return
    if (retained.value?.accountId === id) {
      retained.value.trees = retained.value.trees.filter(tree => tree.id !== treeId)
    }
    try {
      await api.refreshDatabaseQuota(id, signal)
    } finally {
      if (!signal.aborted) await refresh()
    }
    const trees = await api.retainedAppFiles(id, signal)
    if (!signal.aborted) retained.value = { accountId: id, trees }
  }, t('couldNotUpdateRetainedAppFilesOr'))
}
</script>

<template>
  <section class="easy-touch" aria-labelledby="overview-title">
    <PageHeader :title="t('overview')" heading-id="overview-title" :description="t('reviewYourHostingUsageAndManageYour')">
      <button class="primary" type="button" :disabled="pending" @click="refreshHome"><RefreshCw :size="15" aria-hidden="true" /> {{ t('refresh') }}</button>
    </PageHeader>
    <section class="easy-tasks" aria-labelledby="client-tasks">
      <h2 id="client-tasks">{{ t('whatWouldYouLikeToDo') }}</h2>
      <nav class="easy-task-grid" aria-labelledby="client-tasks">
        <RouterLink v-for="task in clientTasks" :key="task.label" class="card easy-task" :to="task.to">
          <span class="stat-icon"><component :is="task.icon" :size="20" aria-hidden="true" /></span>
          <span><strong>{{ task.label }}</strong><small>{{ task.help }}</small></span>
          <ArrowUpRight :size="16" aria-hidden="true" />
        </RouterLink>
      </nav>
    </section>
    <GettingStarted v-if="data?.length" :title="t('gettingStarted')" :storage-key="`lpanel:client-setup:${session.user?.id}:${data.map(({ id }) => id).join(',')}`"
      :items="checklist" />
    <Card class="overview-sites">
      <div class="section-heading">
        <h3>{{ t('yourWebsites') }}</h3>
        <RouterLink :to="{ name: 'sites' }">{{ t('viewAllWebsites') }}</RouterLink>
      </div>
      <ResourceState :pending="sites.pending.value" :error="sites.error.value" @retry="sites.refresh">
        <ul v-if="sitePreview?.length" class="site-preview">
          <li v-for="site in sitePreview" :key="site.id">
            <RouterLink :to="siteRoute(site.id)">{{ site.domain }}</RouterLink>
            <Badge :tone="site.tone">{{ site.label }}</Badge>
          </li>
        </ul>
        <EmptyState v-else :title="t('noSitesYet')" :text="t('addADomainToStartHostingA')">
          <RouterLink class="button-link primary" :to="{ name: 'new-website' }">{{ t('createAWebsite') }}</RouterLink>
        </EmptyState>
      </ResourceState>
    </Card>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <div v-if="data?.length" class="overview-accounts">
        <article v-for="account in data" :key="account.id" class="overview-account" :aria-label="account.username">
          <Card class="account-usage-card">
            <header class="account-card-header">
              <div><h3>{{ t('resourceUsage') }}</h3><p class="mono">{{ account.username }}</p></div>
              <button type="button" :disabled="checking || pending || account.status === 'deleting'" @click="checkUsage(account.id)">
                {{ t('checkDiskUsage') }}
              </button>
            </header>
            <div class="account-usage">
              <UsageBar :label="t('websites')" :used="account.site_count" :limit="account.plan.max_sites" />
              <UsageBar :label="t('databases')" :used="account.database_count" :limit="account.plan.max_databases" />
              <UsageBar v-if="account.disk_used_mb != null" :label="t('disk')" :used="account.disk_used_mb" :limit="account.plan.disk_mb" unit="MiB" />
              <UsageBar v-if="account.bandwidth_used_gb != null" :label="t('monthlyBandwidth')" :used="account.bandwidth_used_gb" :limit="account.plan.bandwidth_gb" unit="GB" />
            </div>
            <p v-if="account.database_quota?.status === 'over_quota'" class="notice" role="status">
              <strong>{{ t('thisAccountIsOverItsDiskQuota') }}</strong> {{ t('freeSomeSpaceOrChooseAPlan') }}
            </p>
            <details class="easy-advanced"><summary>{{ t('advancedStorageDetails') }}</summary>
            <dl class="client-details">
              <template v-if="account.hosting_quota">
                <dt>{{ t('filesystemQuotas') }}</dt>
                <dd>{{ account.hosting_quota.filesystem_enforced ? t('enforced') : t('enforcementUnavailable') }}</dd>
                <dt>{{ t('inodes') }}</dt>
                <dd>
                  {{ account.hosting_quota.inodes == null ? t('unavailable') : formatNumber(account.hosting_quota.inodes) }} /
                  {{ account.hosting_quota.inode_limit == null ? t('unlimited') : formatNumber(account.hosting_quota.inode_limit) }}
                </dd>
                <template v-if="account.hosting_quota.dedicated_ip">
                  <dt>{{ t('dedicatedIp') }}</dt><dd class="mono">{{ account.hosting_quota.dedicated_ip }}</dd>
                </template>
              </template>
              <dt>{{ t('databaseStorage') }}</dt>
              <dd v-if="account.database_quota">
                {{ formatNumber(account.database_quota.database_bytes / 2 ** 20, { maximumFractionDigits: 2 }) }} MiB{{ account.database_quota.database_complete ? '' : t('partial') }}
              </dd>
              <dd v-else>{{ t('awaitingCheck') }}</dd>
              <dt>{{ t('fileStorage') }}</dt>
              <dd>{{ account.database_quota?.file_bytes == null ? t('unavailable') : `${formatNumber(account.database_quota.file_bytes / 2 ** 20, { maximumFractionDigits: 2 })} MiB` }}</dd>
              <template v-if="account.disk_used_mb == null">
                <dt>{{ t('disk') }}</dt><dd>{{ t('diskmbMibAllowance', { diskMb: formatNumber(account.plan.disk_mb) }) }}</dd>
              </template>
              <template v-if="account.database_quota">
                <dt>{{ t('diskQuotaStatus') }}</dt>
                <dd v-if="account.database_quota.status === 'over_quota'">{{ t('storageLimitReached') }}</dd>
                <dd v-else-if="account.database_quota.status === 'within_quota'">{{ t('withinQuota') }}</dd>
                <dd v-else>{{ t('awaitingCompleteCheck') }}</dd>
                <dt>{{ t('lastVerified') }}</dt><dd>{{ formatDate(account.database_quota.last_verified_at ?? null) }}</dd>
              </template>
              <template v-if="account.bandwidth_used_gb == null">
                <dt>{{ t('bandwidth') }}</dt><dd>{{ t('bandwidthgbGbAllowance', { bandwidthGb: formatNumber(account.plan.bandwidth_gb) }) }}</dd>
              </template>
            </dl>
            <p v-if="account.bandwidth_used_gb != null && account.hosting_quota?.bandwidth_blocked" role="status">
              {{ t('theLatestScanReachedYourMonthlyBandwidth') }}
            </p>
            <p v-else-if="account.hosting_quota?.bandwidth_pending">{{ t('bandwidthAccountingIsCatchingUp') }}</p>
            <p class="muted">{{ t('theMonthlyCapBlocksNewRequestsAfter') }}</p>
            <p v-if="account.database_quota && (account.database_quota.file_bytes == null || !account.database_quota.database_complete)">
              {{ t('diskUsageCheckIncomplete') }}
            </p>
            <button type="button" :disabled="checking || account.status === 'deleting'" @click="showRetained(account.id)">
              {{ t('viewRetainedAppFiles') }}
            </button>
            <section v-if="retained?.accountId === account.id" :aria-label="t('retainedAppFiles')">
              <p v-if="!retained.trees.length" role="status">{{ t('noRetainedAppFiles') }}</p>
              <ul v-else>
                <li v-for="tree in retained.trees" :key="tree.id">
                  <span class="mono">{{ tree.id }}</span>
                  <span> · {{ retainedSize(tree.size_bytes) }}</span>
                  <button class="danger" type="button" :disabled="checking" @click="removing = { accountId: account.id, treeId: tree.id }">{{ t('remove') }}</button>
                </li>
              </ul>
            </section>
            </details>
          </Card>
          <Card class="hosting-plan-card">
            <header class="account-card-header">
              <h3>{{ t('hostingPlan') }}</h3>
              <span class="stat-icon"><Package :size="20" aria-hidden="true" /></span>
            </header>
            <div class="hosting-plan-name">
              <strong>{{ account.plan.name }}</strong>
              <Badge :tone="account.status === 'active' ? 'success' : 'warning'">{{ statuses[account.status] }}</Badge>
            </div>
            <template v-if="account.status === 'active'">
              <p>{{ t('requestAnUpgradeForMoreStorageSites') }}</p>
              <RouterLink class="button-link primary" :to="{ name: 'upgrade', query: { account: account.id } }">
                {{ t('upgradePlan') }} <ArrowUpRight :size="15" aria-hidden="true" />
              </RouterLink>
            </template>
          </Card>
        </article>
      </div>
      <EmptyState v-else :title="t('youHaveNoHostingAccountsYet')">
        <RouterLink class="button-link" :to="{ name: 'upgrade' }">{{ t('viewHostingOrderOptions') }}</RouterLink>
      </EmptyState>
    </ResourceState>
    <ConfirmDialog v-if="removing" :title="t('removeRetainedAppFiles')"
      :message="t('permanentlyDeleteTheRetainedFilesForTreeid', { treeId: removing.treeId })"
      :action="t('permanentlyDeleteFiles')" danger verification="DELETE" @close="removing = undefined" @confirm="removeRetained" />
  </section>
</template>
