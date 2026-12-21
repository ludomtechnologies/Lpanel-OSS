<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useActivityApi } from '../api/activity'
import type { components } from '../api/schema'
import EmptyState from '../components/EmptyState.vue'
import DataTable from '../components/DataTable.vue'
import PageHeader from '../components/PageHeader.vue'
import PanelCard from '../components/PanelCard.vue'
import ResourceState from '../components/PanelResourceState.vue'
import { formatDate, useResource } from '../resource'

const api = useActivityApi()
const accounts = useResource(api.accounts, 'Could not load hosting accounts.')
const account = ref('')
const folder = ref<number | null>(null)
const { data, pending, error, refresh } = useResource<components['schemas']['UsageTotal'] | components['schemas']['UsageBrowse'] | null>(
  (signal) => account.value ? api.diskUsage(account.value, signal) : Promise.resolve(null),
  'Could not measure disk usage.',
)
const browser = computed(() => data.value && 'directories' in data.value ? data.value : null)
const current = computed(() => folder.value === null ? null : browser.value?.directories[folder.value])
const rows = computed(() => (browser.value?.directories ?? [])
  .map((directory, index) => ({ ...directory, index }))
  .filter(({ parent }) => parent === folder.value)
  .sort((left, right) => right.usage.bytes - left.usage.bytes || left.name.localeCompare(right.name)))
const breadcrumbs = computed(() => {
  const directories = browser.value?.directories
  const ancestry: { name: string; index: number }[] = []
  let index = folder.value
  while (directories && index !== null) {
    const directory = directories[index]!
    ancestry.unshift({ name: directory.name, index })
    index = directory.parent
  }
  return ancestry
})

watch(accounts.data, (value) => {
  if (!value?.some(({ id }) => id === account.value)) account.value = value?.[0]?.id ?? ''
})
watch(account, () => {
  folder.value = null
  data.value = null
  void refresh()
})
watch(data, () => { folder.value = null })

const amount = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 })
const count = new Intl.NumberFormat()
function formatBytes(bytes: number) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']
  const index = bytes > 0 ? Math.min(units.length - 1, Math.floor(Math.log2(bytes) / 10)) : 0
  return `${amount.format(bytes / 1024 ** index)} ${units[index]}`
}
</script>

<template>
  <section aria-labelledby="disk-usage-title">
    <PageHeader title="Disk usage" heading-id="disk-usage-title" description="Allocated storage and inode counts for hosting account home directories.">
      <button type="button" :disabled="!account || pending" @click="refresh">Refresh measurement</button>
    </PageHeader>
    <ResourceState :pending="accounts.pending.value" :error="accounts.error.value" @retry="accounts.refresh">
      <EmptyState v-if="!accounts.data.value?.length" title="No hosting accounts are available." />
      <PanelCard v-else>
        <label class="field">
          <span>Hosting account</span>
          <select v-model="account">
            <option v-for="item in accounts.data.value" :key="item.id" :value="item.id">{{ item.username }}</option>
          </select>
        </label>
        <ResourceState :pending="pending" :error="error" @retry="refresh">
          <template v-if="data">
            <dl class="client-details">
              <dt>Home directory storage</dt><dd>{{ formatBytes(data.total.bytes) }}</dd>
              <dt>Inodes</dt><dd>{{ count.format(data.total.inodes) }}</dd>
              <dt>Measured</dt><dd>{{ formatDate(data.measured_at) }}</dd>
            </dl>
            <p v-if="!data.complete" role="status">Partial measurement. Some entries were inaccessible or the scan reached its limit.</p>
            <template v-if="browser">
              <p v-if="browser.directories_truncated" role="status">The directory listing reached its display limit.</p>
              <nav aria-label="Current directory">
                <button type="button" :disabled="folder === null" @click="folder = null">Home directory</button>
                <button
                  v-for="crumb in breadcrumbs" :key="crumb.index" type="button"
                  :disabled="crumb.index === folder" @click="folder = crumb.index"
                >{{ crumb.name }}</button>
              </nav>
              <p v-if="current">
                {{ formatBytes(current.usage.bytes) }} · {{ count.format(current.usage.inodes) }} inodes in this directory
              </p>
              <DataTable v-if="rows.length" label="Directory usage" :rows="rows" :search-text="row => row.name"
                :sort-text="row => row.name" v-slot="{ rows: displayed }">
                  <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Directory</th><th role="columnheader" scope="col">Storage</th><th role="columnheader" scope="col">Inodes</th></tr></thead>
                  <tbody role="rowgroup">
                    <tr role="row" v-for="row in displayed" :key="row.index">
                      <th role="rowheader" scope="row"><button type="button" @click="folder = row.index">{{ row.name }}</button></th>
                      <td role="cell" data-label="Storage">{{ formatBytes(row.usage.bytes) }}</td>
                      <td role="cell" data-label="Inodes">{{ count.format(row.usage.inodes) }}</td>
                    </tr>
                  </tbody>
              </DataTable>
              <p v-else>No subdirectories in this measurement.</p>
            </template>
          </template>
        </ResourceState>
      </PanelCard>
    </ResourceState>
  </section>
</template>
