<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'

import { createAdminApi } from '../../admin/api'
import { useSettingsResource } from '../../admin/resource'
import { createClientApi } from '../../panel/api'
import { usePanelApi } from '../api/panel'
import type { components } from '../api/schema'
import DataTable from '../components/DataTable.vue'
import EmptyState from '../components/EmptyState.vue'
import PageHeader from '../components/PageHeader.vue'
import ResourceState from '../components/PanelResourceState.vue'
import StatusPill from '../components/StatusPill.vue'
import { useAction, useResource } from '../resource'
import { useToasts } from '../toasts'
import AuthoritativeDns from './AuthoritativeDns.vue'
import type { Details, ZoneStatus } from './DnsDetails.vue'

type Schemas = components['schemas']
type DnsRecord = Schemas['DnsRecord']
type DnsStatus = Schemas['DnsZoneSummary']['status']
const props = defineProps<{ domain?: string }>()
const panel = usePanelApi()
const admin = panel.role === 'admin' ? createAdminApi(panel) : null
const useDnsResource = admin ? useSettingsResource : useResource
const client = panel.role === 'client' ? createClientApi(panel) : null
const clientApi = () => {
  if (!client) throw new Error('Client DNS API unavailable.')
  return client
}
const toast = useToasts()
const start = ref<string | undefined>()
const selection = ref<{ type: 'template' } | { type: 'zone'; domain: string } | null>(props.domain ? { type: 'zone', domain: props.domain } : null)
const zoneStatuses: Record<DnsStatus, ZoneStatus> = {
  published: { label: 'Published', tone: 'success' },
  pending: { label: 'Pending publication', tone: 'info' },
  failed: { label: 'Publication failed', tone: 'danger' },
  withdrawing: { label: 'Withdrawing', tone: 'warning' },
  withdrawn: { label: 'Withdrawn', tone: 'info' },
}

const setup = useDnsResource(async (signal) => admin?.dnsStatus(signal) ?? null, 'Could not load authoritative DNS settings.')
const showZones = computed(() => !admin || Boolean(setup.data.value?.enabled))
const zones = useDnsResource(async (signal) => {
  if (props.domain || !showZones.value) return null
  if (admin) return admin.dnsZones(start.value, signal)
  return { items: await clientApi().dnsZones(signal), next_after: null }
}, 'Could not load DNS zones.')
async function loadDetails(selected: NonNullable<typeof selection.value>, signal: globalThis.AbortSignal): Promise<Details | null> {
  if (selected.type === 'template' && admin) {
    return { type: 'template', data: await admin.dnsTemplate(signal) }
  }
  if (selected.type === 'zone') {
    if (admin) {
      const data = await admin.dnsZone(selected.domain, signal)
      return { type: 'zone', data, published: data.published, replicas: data.replicas }
    }
    return { type: 'zone', data: await clientApi().dnsZone(selected.domain, signal), published: null }
  }
  return null
}

const detailsView = shallowRef<typeof import('./DnsDetails.vue')['default']>()
const details = useDnsResource(async (signal) => {
  const selected = selection.value
  if (!selected) return null
  const [view, data] = await Promise.all([import('./DnsDetails.vue'), loadDetails(selected, signal)])
  detailsView.value = view.default
  return data
}, 'Could not load DNS records.')
const { busy, run } = useAction()
watch(showZones, (enabled) => {
  if (!enabled) {
    start.value = undefined
    select(null)
  }
  void zones.refresh()
})

function select(value: typeof selection.value) {
  selection.value = value
  void details.refresh()
}

function refresh() {
  if (admin) void setup.refresh()
  if (showZones.value) void zones.refresh()
  if (selection.value) void details.refresh()
}

function page(after?: string) {
  start.value = after
  void zones.refresh()
}

function save(records: DnsRecord[]) {
  const current = details.data.value
  const selected = selection.value
  if (!current || !selected) return
  void run(async (signal) => {
    if (admin && selected.type === 'template' && current.type === 'template') {
      const data = await admin.saveDnsTemplate({ records }, signal)
      if (signal.aborted) return
      details.data.value = { type: 'template', data }
      toast.show('DNS template saved.')
    } else if (client && selected.type === 'zone' && current.type === 'zone') {
      const data = await client.saveDnsZone(selected.domain, { records, revision: current.data.revision }, signal)
      if (signal.aborted) return
      details.data.value = { type: 'zone', data, published: null }
      toast.show('DNS records saved.')
      await zones.refresh()
    }
  }, 'Could not save DNS records.')
}

function changeDnssec(request: Schemas['DnssecEnable'] | Schemas['DnssecDisable']) {
  const current = details.data.value
  const selected = selection.value
  if (!admin || current?.type !== 'zone' || selected?.type !== 'zone') return
  void run(async (signal) => {
    const data = await admin.changeDnssec(selected.domain, request, signal)
    if (signal.aborted) return
    details.data.value = { type: 'zone', data, published: data.published, replicas: data.replicas }
    toast.show(request.action === 'enable' ? 'DNSSEC signing queued.' : 'DNSSEC withdrawal scheduled.')
    await zones.refresh()
  }, 'Could not change DNSSEC.')
}
</script>

<template>
  <section aria-labelledby="dns-title">
    <PageHeader title="Domain settings" :description="admin ? 'Manage domain records and choose which records new domains start with.' : 'Manage the records for your website addresses.'" heading-id="dns-title">
      <button v-if="admin && showZones && zones.data.value" id="default-zone-template" type="button" :disabled="busy" @click="select({ type: 'template' })">Default zone template</button>
      <template #secondary>
        <button type="button" :disabled="busy || setup.pending.value || zones.pending.value || details.pending.value" @click="refresh">Refresh</button>
      </template>
    </PageHeader>
    <ResourceState v-if="admin" :pending="setup.pending.value && !setup.data.value" :error="setup.error.value" @retry="setup.refresh">
      <AuthoritativeDns v-if="setup.data.value" :status="setup.data.value" @changed="setup.refresh" />
    </ResourceState>
    <ResourceState v-if="!domain && showZones" :pending="zones.pending.value" :error="zones.error.value" @retry="zones.refresh">
      <template v-if="zones.data.value?.items.length">
        <DataTable label="DNS zones" :rows="zones.data.value.items" :search-text="zone => zone.domain" :sort-text="zone => zone.domain"
          :server-page="Boolean(admin)" v-slot="{ rows }">
          <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Domain</th><th role="columnheader" scope="col">Status</th></tr></thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="zone in rows" :key="zone.domain">
              <td role="cell" data-label="Domain"><button type="button" :disabled="busy" :aria-pressed="selection?.type === 'zone' && selection.domain === zone.domain" @click="select({ type: 'zone', domain: zone.domain })">{{ zone.domain }}</button></td>
              <td role="cell" data-label="Status"><StatusPill :tone="zoneStatuses[zone.status].tone">{{ zoneStatuses[zone.status].label }}</StatusPill></td>
            </tr>
          </tbody>
        </DataTable>
        <div v-if="start || zones.data.value.next_after" class="actions dns-pagination">
          <button v-if="start" type="button" :disabled="busy" @click="page()">First page</button>
          <button v-if="zones.data.value.next_after" type="button" :disabled="busy" @click="page(zones.data.value.next_after)">Next page</button>
        </div>
      </template>
      <EmptyState v-else title="No DNS zones" />
    </ResourceState>
    <section v-if="selection && showZones" :class="admin ? 'admin-surface' : 'client-surface'" class="dns-details" aria-labelledby="dns-records-title">
      <h3 id="dns-records-title">{{ selection.type === 'template' ? 'Default zone template' : selection.domain }}</h3>
      <ResourceState :pending="details.pending.value" :error="details.error.value" @retry="details.refresh">
        <component
          :is="detailsView"
          v-if="details.data.value"
          :detail="details.data.value"
          :status="details.data.value.type === 'zone' ? zoneStatuses[details.data.value.data.status] : undefined"
          :admin="Boolean(admin)"
          :editable="Boolean(client) || selection.type === 'template'"
          :busy="busy"
          @change-dnssec="changeDnssec"
          @save="save"
        />
      </ResourceState>
    </section>
  </section>
</template>

<style scoped>
.dns-details, .dns-pagination { margin-top: 1rem; }
</style>
