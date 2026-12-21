<script setup lang="ts">
import { formatNumber } from '../format'
import { t } from '../i18n'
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
const accounts = useResource(api.accounts, t('couldNotLoadHostingAccounts'))
const account = ref('')
const folder = ref<number | null>(null)
const { data, pending, error, refresh } = useResource<components['schemas']['UsageTotal'] | components['schemas']['UsageBrowse'] | null>(
  (signal) => account.value ? api.diskUsage(account.value, signal) : Promise.resolve(null),
  t('couldNotMeasureDiskUsage'),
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

function formatBytes(bytes: number) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', t('pib')]
  const index = bytes > 0 ? Math.min(units.length - 1, Math.floor(Math.log2(bytes) / 10)) : 0
  return `${formatNumber(bytes / 1024 ** index, { maximumFractionDigits: 2 })} ${units[index]}`
}
</script>

<template>
  <section aria-labelledby="disk-usage-title">
    <PageHeader :title="t('diskUsage')" heading-id="disk-usage-title" :description="t('allocatedStorageAndInodeCountsForHosting')">
      <button type="button" :disabled="!account || pending" @click="refresh">{{ t('refreshMeasurement') }}</button>
    </PageHeader>
    <ResourceState :pending="accounts.pending.value" :error="accounts.error.value" @retry="accounts.refresh">
      <EmptyState v-if="!accounts.data.value?.length" :title="t('noHostingAccountsAreAvailable')" />
      <PanelCard v-else>
        <label class="field">
          <span>{{ t('hostingAccount') }}</span>
          <select v-model="account">
            <option v-for="item in accounts.data.value" :key="item.id" :value="item.id">{{ item.username }}</option>
          </select>
        </label>
        <ResourceState :pending="pending" :error="error" @retry="refresh">
          <template v-if="data">
            <dl class="client-details">
              <dt>{{ t('homeDirectoryStorage') }}</dt><dd>{{ formatBytes(data.total.bytes) }}</dd>
              <dt>{{ t('inodes') }}</dt><dd>{{ formatNumber(data.total.inodes) }}</dd>
              <dt>{{ t('measured') }}</dt><dd>{{ formatDate(data.measured_at) }}</dd>
            </dl>
            <p v-if="!data.complete" role="status">{{ t('partialMeasurementSomeEntriesWereInaccessibleOr') }}</p>
            <template v-if="browser">
              <p v-if="browser.directories_truncated" role="status">{{ t('theDirectoryListingReachedItsDisplayLimit') }}</p>
              <nav :aria-label="t('currentDirectory')">
                <button type="button" :disabled="folder === null" @click="folder = null">{{ t('homeDirectory') }}</button>
                <button
                  v-for="crumb in breadcrumbs" :key="crumb.index" type="button"
                  :disabled="crumb.index === folder" @click="folder = crumb.index"
                >{{ crumb.name }}</button>
              </nav>
              <p v-if="current">
                {{ t('formatbytesValueInodesInThisDirectory', { formatBytes: formatBytes(current.usage.bytes), value: formatNumber(current.usage.inodes) }) }}
              </p>
              <DataTable v-if="rows.length" :label="t('directoryUsage')" :rows="rows" :search-text="row => row.name"
                :sort-text="row => row.name" v-slot="{ rows: displayed }">
                  <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('directory') }}</th><th role="columnheader" scope="col">{{ t('storage') }}</th><th role="columnheader" scope="col">{{ t('inodes') }}</th></tr></thead>
                  <tbody role="rowgroup">
                    <tr role="row" v-for="row in displayed" :key="row.index">
                      <th role="rowheader" scope="row"><button type="button" @click="folder = row.index">{{ row.name }}</button></th>
                      <td role="cell" :data-label="t('storage')">{{ formatBytes(row.usage.bytes) }}</td>
                      <td role="cell" :data-label="t('inodes')">{{ formatNumber(row.usage.inodes) }}</td>
                    </tr>
                  </tbody>
              </DataTable>
              <p v-else>{{ t('noSubdirectoriesInThisMeasurement') }}</p>
            </template>
          </template>
        </ResourceState>
      </PanelCard>
    </ResourceState>
  </section>
</template>
