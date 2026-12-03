<script setup lang="ts">
import Badge from '../../shared/components/StatusPill.vue'
import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import { computed, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'

import { useAdminApi } from '../api'
import { formatDate, useResource } from '../resource'
import ResourceState from '../../shared/components/PanelResourceState.vue'

const props = defineProps<{ section: 'clients' | 'accounts' | 'audit-log' | 'jobs' }>()
const api = useAdminApi()
const pages = ref<(string | undefined)[]>([undefined])
const beforeId = computed(() => pages.value.at(-1))

const directories = {
  clients: { title: 'Clients', columns: ['Name', 'Email', 'Verified', 'Status', 'Joined'] },
  accounts: { title: 'Accounts', columns: ['Username', 'Client ID', 'Plan ID', 'Status', 'Database usage', 'File usage', 'Disk quota', 'Quota status', 'Last verified'] },
  'audit-log': { title: 'Audit log', columns: ['Action', 'Target', 'User ID', 'IP address', 'Time'] },
  jobs: { title: 'Jobs', columns: ['Job', 'Kind', 'Status', 'Created', 'Finished'] },
}
const directory = computed(() => directories[props.section])
const mib = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 })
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

const { data, pending, error, refresh } = useResource(async (signal) => {
  switch (props.section) {
    case 'clients': {
      const page = await api.clients(beforeId.value, signal)
      return {
        next: page.next_before_id,
        rows: page.items.map((item) => ({
          id: item.id,
          cells: [item.name, item.email, formatDate(item.email_verified_at), item.status, formatDate(item.created_at)],
        })),
      }
    }
    case 'accounts': {
      const accounts = await api.accounts(signal)
      return {
        next: null,
        rows: accounts.map((item) => ({
          id: item.id,
          cells: [
            item.username, item.owner_user_id, item.plan_id, item.status,
            item.database_quota ? `${mib.format(item.database_quota.database_bytes / 2 ** 20)} MiB${item.database_quota.database_complete ? '' : ' (partial)'}` : null,
            item.database_quota?.file_bytes == null ? null : `${mib.format(item.database_quota.file_bytes / 2 ** 20)} MiB`,
            item.database_quota ? `${mib.format(item.database_quota.disk_mb)} MiB` : null,
            item.database_quota ? databaseStatus[item.database_quota.status] : 'Awaiting check',
            formatDate(item.database_quota?.last_verified_at ?? null),
          ],
        })),
      }
    }
    case 'audit-log': {
      const page = await api.auditLog(beforeId.value, signal)
      return {
        next: page.next_before_id,
        rows: page.items.map((item) => ({
          id: item.id,
          cells: [item.action, item.target, item.user_id, item.ip, formatDate(item.created_at)],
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

watch(() => props.section, () => {
  pages.value = [undefined]
  void refresh()
})

function goTo(next: string | null) {
  if (next === null) pages.value.pop()
  else pages.value.push(next)
  void refresh()
}
</script>

<template>
  <section>
    <div class="section-heading">
      <h2>{{ directory.title }}</h2>
      <button type="button" :disabled="pending" @click="refresh">Refresh</button>
    </div>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="data?.rows.length" :label="directory.title">
        <thead role="rowgroup">
          <tr role="row"><th role="columnheader" v-for="column in directory.columns" :key="column" scope="col">{{ column }}</th></tr>
        </thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="row in data.rows" :key="row.id">
            <td role="cell" v-for="(cell, index) in row.cells" :key="index" :data-label="directory.columns[index]">
              <RouterLink v-if="section === 'jobs' && index === 0" :to="{ name: 'job', params: { id: row.id } }">
                {{ cell }}
              </RouterLink>
              <Badge
                v-else-if="directory.columns[index] === 'Status' || directory.columns[index] === 'Quota status'"
                :tone="statusTone(cell)"
              >{{ cell ?? '—' }}</Badge>
              <template v-else>{{ cell ?? '—' }}</template>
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
  </section>
</template>
