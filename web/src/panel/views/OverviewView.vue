<script setup lang="ts">
import { RouterLink } from 'vue-router'

import ResourceState from '../../shared/components/ResourceState.vue'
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
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <div v-if="data?.length" class="client-grid">
        <section v-for="account in data" :key="account.id" class="client-surface">
          <h3>{{ account.username }}</h3>
          <dl class="client-details">
            <dt>Plan</dt><dd>{{ account.plan.name }}</dd>
            <dt>Status</dt><dd>{{ statuses[account.status] }}</dd>
            <dt>Sites</dt><dd>{{ account.site_count }} of {{ account.plan.max_sites }} used</dd>
            <dt>Databases</dt><dd>{{ account.database_count }} of {{ account.plan.max_databases }} used</dd>
            <dt>Database storage</dt>
            <dd v-if="account.database_quota">
              {{ mib.format(account.database_quota.database_bytes / 2 ** 20) }} MiB{{ account.database_quota.database_complete ? '' : ' (partial)' }}
            </dd>
            <dd v-else>Awaiting check</dd>
            <dt>File storage</dt>
            <dd>{{ account.database_quota?.file_bytes == null ? 'Unavailable' : `${mib.format(account.database_quota.file_bytes / 2 ** 20)} MiB` }}</dd>
            <dt>Disk</dt>
            <dd v-if="account.disk_used_mb != null">{{ mib.format(account.disk_used_mb) }} of {{ account.plan.disk_mb }} MiB used</dd>
            <dd v-else>{{ account.plan.disk_mb }} MiB allowance</dd>
            <template v-if="account.database_quota">
              <dt>Disk quota status</dt>
              <dd v-if="account.database_quota.status === 'over_quota'" role="status">
                <strong>This account is over its disk quota.</strong>
              </dd>
              <dd v-else-if="account.database_quota.status === 'within_quota'">Within quota</dd>
              <dd v-else>Awaiting complete check</dd>
              <dt>Last verified</dt><dd>{{ formatDate(account.database_quota.last_verified_at ?? null) }}</dd>
            </template>
            <dt>Bandwidth</dt>
            <dd v-if="account.bandwidth_used_gb != null">{{ account.bandwidth_used_gb }} of {{ account.plan.bandwidth_gb }} GB used</dd>
            <dd v-else>{{ account.plan.bandwidth_gb }} GB allowance</dd>
          </dl>
          <p v-if="account.database_quota && (account.database_quota.file_bytes == null || !account.database_quota.database_complete)">
            Disk usage check incomplete.
          </p>
          <button type="button" :disabled="checking || pending || account.status === 'deleting'" @click="checkUsage(account.id)">
            Check disk usage
          </button>
          <RouterLink v-if="account.status === 'active'" :to="{ name: 'upgrade', query: { account: account.id } }">
            Upgrade plan
          </RouterLink>
        </section>
      </div>
      <p v-else class="client-surface">
        You have no hosting accounts yet. <RouterLink :to="{ name: 'upgrade' }">View hosting order options</RouterLink>
      </p>
    </ResourceState>
  </section>
</template>
