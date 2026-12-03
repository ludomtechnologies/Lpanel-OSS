<script setup lang="ts">
import { ArrowUpRight, Database, Globe, ShieldCheck } from '@lucide/vue'
import { RouterLink } from 'vue-router'

import Badge from '../../shared/components/StatusPill.vue'
import Card from '../../shared/components/PanelCard.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import UsageBar from '../../shared/components/UsageBar.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { formatDate, useAction, useResource } from '../../shared/resource'
import { useClientApi } from '../api'

const api = useClientApi()
const { data, pending, error, refresh } = useResource(api.accounts, 'Could not load your hosting accounts.')
const statuses = { active: 'Active', suspended: 'Suspended', deleting: 'Deletion pending' }
const { busy: checking, run } = useAction()
const mib = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 })
function checkUsage(id: number) {
  void run(async (signal) => {
    await api.refreshDatabaseQuota(id, signal)
    if (!signal.aborted) await refresh()
  }, 'Could not check disk usage.')
}
</script>

<template>
  <section aria-labelledby="overview-title">
    <div class="client-heading">
      <h2 id="overview-title">Overview</h2>
      <button type="button" :disabled="pending" @click="refresh">Refresh</button>
    </div>
    <div v-if="data?.some(({ status }) => status === 'active')" class="actions overview-actions">
      <RouterLink class="button-link primary" :to="{ name: 'sites', hash: '#add-site' }"><Globe :size="16" aria-hidden="true" /> Manage sites</RouterLink>
      <RouterLink class="button-link" :to="{ name: 'databases' }"><Database :size="16" aria-hidden="true" /> Manage databases</RouterLink>
      <RouterLink class="button-link" :to="{ name: 'ssl' }"><ShieldCheck :size="16" aria-hidden="true" /> SSL certificates</RouterLink>
    </div>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <div v-if="data?.length" class="client-grid">
        <Card v-for="account in data" :key="account.id">
          <header class="account-card-header">
            <div><h3>{{ account.username }}</h3><p>{{ account.plan.name }}</p></div>
            <Badge :tone="account.status === 'active' ? 'success' : 'warning'">{{ statuses[account.status] }}</Badge>
          </header>
          <div class="account-usage">
            <UsageBar label="Sites" :used="account.site_count" :limit="account.plan.max_sites" />
            <UsageBar label="Databases" :used="account.database_count" :limit="account.plan.max_databases" />
            <UsageBar v-if="account.disk_used_mb != null" label="Disk" :used="account.disk_used_mb" :limit="account.plan.disk_mb" unit="MiB" />
            <UsageBar v-if="account.bandwidth_used_gb != null" label="Bandwidth" :used="account.bandwidth_used_gb" :limit="account.plan.bandwidth_gb" unit="GB" />
          </div>
          <dl class="client-details">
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
              <dd v-if="account.database_quota.status === 'over_quota'" role="status">
                <strong>This account is over its disk quota.</strong>
              </dd>
              <dd v-else-if="account.database_quota.status === 'within_quota'">Within quota</dd>
              <dd v-else>Awaiting complete check</dd>
              <dt>Last verified</dt><dd>{{ formatDate(account.database_quota.last_verified_at ?? null) }}</dd>
            </template>
            <template v-if="account.bandwidth_used_gb == null">
              <dt>Bandwidth</dt><dd>{{ account.plan.bandwidth_gb }} GB allowance</dd>
            </template>
          </dl>
          <p v-if="account.database_quota && (account.database_quota.file_bytes == null || !account.database_quota.database_complete)">
            Disk usage check incomplete.
          </p>
          <div class="actions">
            <button type="button" :disabled="checking || pending || account.status === 'deleting'" @click="checkUsage(account.id)">
              Check disk usage
            </button>
            <RouterLink v-if="account.status === 'active'" class="button-link ghost" :to="{ name: 'upgrade', query: { account: account.id } }">
              Upgrade plan <ArrowUpRight :size="15" aria-hidden="true" />
            </RouterLink>
          </div>
        </Card>
      </div>
      <EmptyState v-else title="You have no hosting accounts yet.">
        <RouterLink class="button-link" :to="{ name: 'upgrade' }">View hosting order options</RouterLink>
      </EmptyState>
    </ResourceState>
  </section>
</template>
