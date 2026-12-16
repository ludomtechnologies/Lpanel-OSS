<script setup lang="ts">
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
const { data, pending, error, refresh } = useResource(api.accounts, 'Could not load your hosting accounts.')
const sites = useResource(api.sites, 'Could not load your sites.')
const session = useSessionStore()
const email = useResource(api.mail, 'Could not check email setup.')
const backups = useResource(api.backups, 'Could not check the first backup.')
const readySites = computed(() => sites.data.value?.filter((site) => !site.pending_action))
const connection = useResource(async (signal) => {
  const site = readySites.value?.[0]
  return site ? api.domainConnection(site.id, signal) : null
}, 'Could not check the domain.')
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
  if (site.pending_action) return { ...site, label: 'Change pending', tone: 'warning' as const }
  if (account && account.status !== 'active') return { ...site, label: 'Inactive account', tone: 'warning' as const }
  return { ...site, label: site.ssl_enabled ? 'Secure browsing is on' : 'Set up secure browsing', tone: site.ssl_enabled ? 'success' as const : 'warning' as const }
}))
const statuses = { active: 'Active', suspended: 'Suspended', deleting: 'Deletion pending' }
const { busy: checking, run } = useAction()
const mib = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 })
const retained = ref<{ accountId: number; trees: ClientSchema['RetainedTree'][] }>()
const removing = ref<{ accountId: number; treeId: string }>()

function retainedSize(bytes: number | null) {
  if (bytes === null) return 'Size unavailable'
  return bytes < 2 ** 20 ? `${mib.format(bytes / 2 ** 10)} KiB` : `${mib.format(bytes / 2 ** 20)} MiB`
}

function checkUsage(id: number) {
  void run(async (signal) => {
    await api.refreshDatabaseQuota(id, signal)
    if (!signal.aborted) await refresh()
  }, 'Could not check disk usage.')
}

function showRetained(id: number) {
  void run(async (signal) => {
    const trees = await api.retainedAppFiles(id, signal)
    if (signal.aborted) return
    removing.value = undefined
    retained.value = { accountId: id, trees }
  }, 'Could not load retained app files.')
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
  }, 'Could not update retained app files or disk usage.')
}
</script>

<template>
  <section class="easy-touch" aria-labelledby="overview-title">
    <PageHeader title="Overview" heading-id="overview-title" description="Review your hosting usage and manage your plan.">
      <button class="primary" type="button" :disabled="pending" @click="refreshHome"><RefreshCw :size="15" aria-hidden="true" /> Refresh</button>
    </PageHeader>
    <section class="easy-tasks" aria-labelledby="client-tasks">
      <h2 id="client-tasks">What would you like to do?</h2>
      <nav class="easy-task-grid" aria-labelledby="client-tasks">
        <RouterLink v-for="task in clientTasks" :key="task.label" class="card easy-task" :to="task.to">
          <span class="stat-icon"><component :is="task.icon" :size="20" aria-hidden="true" /></span>
          <span><strong>{{ task.label }}</strong><small>{{ task.help }}</small></span>
          <ArrowUpRight :size="16" aria-hidden="true" />
        </RouterLink>
      </nav>
    </section>
    <GettingStarted v-if="data?.length" title="Getting started" :storage-key="`lpanel:client-setup:${session.user?.id}:${data.map(({ id }) => id).join(',')}`"
      :items="checklist" />
    <Card class="overview-sites">
      <div class="section-heading">
        <h3>Your websites</h3>
        <RouterLink :to="{ name: 'sites' }">View all websites</RouterLink>
      </div>
      <ResourceState :pending="sites.pending.value" :error="sites.error.value" @retry="sites.refresh">
        <ul v-if="sitePreview?.length" class="site-preview">
          <li v-for="site in sitePreview" :key="site.id">
            <RouterLink :to="siteRoute(site.id)">{{ site.domain }}</RouterLink>
            <Badge :tone="site.tone">{{ site.label }}</Badge>
          </li>
        </ul>
        <EmptyState v-else title="No sites yet" text="Add a domain to start hosting a website.">
          <RouterLink class="button-link primary" :to="{ name: 'new-website' }">Create a website</RouterLink>
        </EmptyState>
      </ResourceState>
    </Card>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <div v-if="data?.length" class="overview-accounts">
        <article v-for="account in data" :key="account.id" class="overview-account" :aria-label="account.username">
          <Card class="account-usage-card">
            <header class="account-card-header">
              <div><h3>Resource usage</h3><p class="mono">{{ account.username }}</p></div>
              <button type="button" :disabled="checking || pending || account.status === 'deleting'" @click="checkUsage(account.id)">
                Check disk usage
              </button>
            </header>
            <div class="account-usage">
              <UsageBar label="Websites" :used="account.site_count" :limit="account.plan.max_sites" />
              <UsageBar label="Databases" :used="account.database_count" :limit="account.plan.max_databases" />
              <UsageBar v-if="account.disk_used_mb != null" label="Disk" :used="account.disk_used_mb" :limit="account.plan.disk_mb" unit="MiB" />
              <UsageBar v-if="account.bandwidth_used_gb != null" label="Monthly bandwidth" :used="account.bandwidth_used_gb" :limit="account.plan.bandwidth_gb" unit="GB" />
            </div>
            <p v-if="account.database_quota?.status === 'over_quota'" class="notice" role="status">
              <strong>This account is over its disk quota.</strong> Free some space or choose a plan with more storage.
            </p>
            <details class="easy-advanced"><summary>Advanced storage details</summary>
            <dl class="client-details">
              <template v-if="account.hosting_quota">
                <dt>Filesystem quotas</dt>
                <dd>{{ account.hosting_quota.filesystem_enforced ? 'Enforced' : 'Enforcement unavailable' }}</dd>
                <dt>Inodes</dt>
                <dd>{{ account.hosting_quota.inodes ?? 'Unavailable' }} / {{ account.hosting_quota.inode_limit ?? 'Unlimited' }}</dd>
                <template v-if="account.hosting_quota.dedicated_ip">
                  <dt>Dedicated IP</dt><dd class="mono">{{ account.hosting_quota.dedicated_ip }}</dd>
                </template>
              </template>
              <dt>Database storage</dt>
              <dd v-if="account.database_quota">
                {{ mib.format(account.database_quota.database_bytes / 2 ** 20) }} MiB{{ account.database_quota.database_complete ? '' : ' (partial)' }}
              </dd>
              <dd v-else>Awaiting check</dd>
              <dt>File storage</dt>
              <dd>{{ account.database_quota?.file_bytes == null ? 'Unavailable' : `${mib.format(account.database_quota.file_bytes / 2 ** 20)} MiB` }}</dd>
              <template v-if="account.disk_used_mb == null">
                <dt>Disk</dt><dd>{{ account.plan.disk_mb }} MiB allowance</dd>
              </template>
              <template v-if="account.database_quota">
                <dt>Disk quota status</dt>
                <dd v-if="account.database_quota.status === 'over_quota'">Storage limit reached</dd>
                <dd v-else-if="account.database_quota.status === 'within_quota'">Within quota</dd>
                <dd v-else>Awaiting complete check</dd>
                <dt>Last verified</dt><dd>{{ formatDate(account.database_quota.last_verified_at ?? null) }}</dd>
              </template>
              <template v-if="account.bandwidth_used_gb == null">
                <dt>Bandwidth</dt><dd>{{ account.plan.bandwidth_gb }} GB allowance</dd>
              </template>
            </dl>
            <p v-if="account.bandwidth_used_gb != null && account.hosting_quota?.bandwidth_blocked" role="status">
              The latest scan reached your monthly bandwidth cap. New requests are paused.
            </p>
            <p v-else-if="account.hosting_quota?.bandwidth_pending">Bandwidth accounting is catching up.</p>
            <p class="muted">The monthly cap blocks new requests after the next scan. Long-running responses already in progress can finish.</p>
            <p v-if="account.database_quota && (account.database_quota.file_bytes == null || !account.database_quota.database_complete)">
              Disk usage check incomplete.
            </p>
            <button type="button" :disabled="checking || account.status === 'deleting'" @click="showRetained(account.id)">
              View retained app files
            </button>
            <section v-if="retained?.accountId === account.id" aria-label="Retained app files">
              <p v-if="!retained.trees.length" role="status">No retained app files.</p>
              <ul v-else>
                <li v-for="tree in retained.trees" :key="tree.id">
                  <span class="mono">{{ tree.id }}</span>
                  <span> · {{ retainedSize(tree.size_bytes) }}</span>
                  <button class="danger" type="button" :disabled="checking" @click="removing = { accountId: account.id, treeId: tree.id }">Remove</button>
                </li>
              </ul>
            </section>
            </details>
          </Card>
          <Card class="hosting-plan-card">
            <header class="account-card-header">
              <h3>Hosting plan</h3>
              <span class="stat-icon"><Package :size="20" aria-hidden="true" /></span>
            </header>
            <div class="hosting-plan-name">
              <strong>{{ account.plan.name }}</strong>
              <Badge :tone="account.status === 'active' ? 'success' : 'warning'">{{ statuses[account.status] }}</Badge>
            </div>
            <template v-if="account.status === 'active'">
              <p>Request an upgrade for more storage, sites, or databases.</p>
              <RouterLink class="button-link primary" :to="{ name: 'upgrade', query: { account: account.id } }">
                Upgrade plan <ArrowUpRight :size="15" aria-hidden="true" />
              </RouterLink>
            </template>
          </Card>
        </article>
      </div>
      <EmptyState v-else title="You have no hosting accounts yet.">
        <RouterLink class="button-link" :to="{ name: 'upgrade' }">View hosting order options</RouterLink>
      </EmptyState>
    </ResourceState>
    <ConfirmDialog v-if="removing" title="Remove retained app files"
      :message="`Permanently delete the retained files for ${removing.treeId}?`"
      action="Permanently delete files" danger verification="DELETE" @close="removing = undefined" @confirm="removeRetained" />
  </section>
</template>
