<script setup lang="ts">
import { RouterLink } from 'vue-router'

import ResourceState from '../../shared/components/ResourceState.vue'
import { useResource } from '../../shared/resource'
import { useClientApi } from '../api'

const api = useClientApi()
const { data, pending, error, refresh } = useResource(api.accounts, 'Could not load your hosting accounts.')
const statuses = { active: 'Active', suspended: 'Suspended', deleting: 'Deletion pending' }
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
            <dt>Disk</dt>
            <dd v-if="account.disk_used_mb != null">{{ account.disk_used_mb }} of {{ account.plan.disk_mb }} MB used</dd>
            <dd v-else>{{ account.plan.disk_mb }} MB allowance</dd>
            <dt>Bandwidth</dt>
            <dd v-if="account.bandwidth_used_gb != null">{{ account.bandwidth_used_gb }} of {{ account.plan.bandwidth_gb }} GB used</dd>
            <dd v-else>{{ account.plan.bandwidth_gb }} GB allowance</dd>
          </dl>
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
