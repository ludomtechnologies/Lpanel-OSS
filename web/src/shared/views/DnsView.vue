<script setup lang="ts">
import { ref } from 'vue'

import { createAdminApi } from '../../admin/api'
import { createClientApi } from '../../panel/api'
import { usePanelApi } from '../api/panel'
import type { components } from '../api/schema'
import DataTable from '../components/DataTable.vue'
import DnsRecords from '../components/DnsRecords.vue'
import DnssecSettings from '../components/DnssecSettings.vue'
import EmptyState from '../components/EmptyState.vue'
import PageHeader from '../components/PageHeader.vue'
import ResourceState from '../components/PanelResourceState.vue'
import StatusPill from '../components/StatusPill.vue'
import { useAction, useResource } from '../resource'
import { useToasts } from '../toasts'

type Schemas = components['schemas']
type DnsRecord = Schemas['DnsRecord']
type DnsStatus = Schemas['DnsZoneSummary']['status']
type Details =
  | { type: 'zone'; data: Schemas['DnsZoneView']; published: Schemas['DnsPublished'] | null }
  | { type: 'template'; data: Schemas['DnsTemplateView'] }
const panel = usePanelApi()
const admin = panel.role === 'admin' ? createAdminApi(panel) : null
const client = panel.role === 'client' ? createClientApi(panel) : null
const clientApi = () => {
  if (!client) throw new Error('Client DNS API unavailable.')
  return client
}
const toast = useToasts()
const start = ref<string | undefined>()
const selection = ref<{ type: 'template' } | { type: 'zone'; domain: string } | null>(null)
const labels: Record<DnsStatus, string> = {
  published: 'Published', pending: 'Pending publication', failed: 'Publication failed',
  withdrawing: 'Withdrawing', withdrawn: 'Withdrawn',
}
const tones: Record<DnsStatus, 'success' | 'warning' | 'danger' | 'info'> = {
  published: 'success', pending: 'info', failed: 'danger', withdrawing: 'warning', withdrawn: 'info',
}

const zones = useResource(async (signal) => {
  if (admin) return admin.dnsZones(start.value, signal)
  return { items: await clientApi().dnsZones(signal), next_after: null }
}, 'Could not load DNS zones.')
const details = useResource<Details | null>(async (signal) => {
  const selected = selection.value
  if (selected?.type === 'template' && admin) {
    return { type: 'template', data: await admin.dnsTemplate(signal) }
  }
  if (selected?.type === 'zone') {
    if (admin) {
      const data = await admin.dnsZone(selected.domain, signal)
      return { type: 'zone', data, published: data.published }
    }
    return { type: 'zone', data: await clientApi().dnsZone(selected.domain, signal), published: null }
  }
  return null
}, 'Could not load DNS records.')
const { busy, run } = useAction()

function select(value: typeof selection.value) {
  selection.value = value
  void details.refresh()
}

function refresh() {
  void zones.refresh()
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
    details.data.value = { type: 'zone', data, published: data.published }
    toast.show(request.action === 'enable' ? 'DNSSEC signing queued.' : 'DNSSEC withdrawal scheduled.')
    await zones.refresh()
  }, 'Could not change DNSSEC.')
}
</script>

<template>
  <section aria-labelledby="dns-title">
    <PageHeader title="DNS" :description="admin ? 'View authoritative zones and set the default records for new zones.' : 'Manage authoritative DNS records for your hosted domains.'" heading-id="dns-title">
      <button type="button" :disabled="busy || zones.pending.value || details.pending.value" @click="refresh">Refresh</button>
      <button v-if="admin && zones.data.value" type="button" :disabled="busy" @click="select({ type: 'template' })">Default zone template</button>
    </PageHeader>
    <ResourceState :pending="zones.pending.value" :error="zones.error.value" @retry="zones.refresh">
      <template v-if="zones.data.value?.items.length">
        <DataTable label="DNS zones">
          <thead><tr><th scope="col">Domain</th><th scope="col">Status</th></tr></thead>
          <tbody>
            <tr v-for="zone in zones.data.value.items" :key="zone.domain">
              <td><button type="button" :disabled="busy" :aria-pressed="selection?.type === 'zone' && selection.domain === zone.domain" @click="select({ type: 'zone', domain: zone.domain })">{{ zone.domain }}</button></td>
              <td><StatusPill :tone="tones[zone.status]">{{ labels[zone.status] }}</StatusPill></td>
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
    <section v-if="selection" :class="admin ? 'admin-surface' : 'client-surface'" class="dns-details" aria-labelledby="dns-records-title">
      <h3 id="dns-records-title">{{ selection.type === 'template' ? 'Default zone template' : selection.domain }}</h3>
      <ResourceState :pending="details.pending.value" :error="details.error.value" @retry="details.refresh">
        <template v-if="details.data.value">
          <p v-if="selection.type === 'template'">Changes apply to newly created zones.</p>
          <p v-if="details.data.value.type === 'zone'"><StatusPill :tone="tones[details.data.value.data.status]">{{ labels[details.data.value.data.status] }}</StatusPill></p>
          <p><strong>Nameservers (NS)</strong> {{ details.data.value.data.nameservers.join(', ') }}</p>
          <p v-if="details.data.value.type === 'zone' && details.data.value.published">
            <strong>Last verified SOA serial</strong> {{ details.data.value.published.serial }}
          </p>
          <DnssecSettings
            v-if="details.data.value.type === 'zone' && details.data.value.data.dnssec"
            :key="details.data.value.data.domain"
            :zone="details.data.value.data"
            :admin="Boolean(admin)"
            :published="Boolean(details.data.value.published)"
            :busy="busy"
            @change="changeDnssec"
          />
          <details v-if="details.data.value.type === 'zone' && details.data.value.published && details.data.value.data.status !== 'published'">
            <summary>Last verified records</summary>
            <p><strong>Nameservers (NS)</strong> {{ details.data.value.published.nameservers.join(', ') }}</p>
            <DnsRecords :records="details.data.value.published.records" :limit="0" :editable="false" :busy="false" button-label="" />
          </details>
          <DnsRecords
            :records="details.data.value.data.records"
            :limit="details.data.value.data.record_limit ?? 100"
            :editable="Boolean(client) || selection.type === 'template'"
            :busy="busy"
            :button-label="selection.type === 'template' ? 'Save template' : 'Save records'"
            @save="save"
          />
        </template>
      </ResourceState>
    </section>
  </section>
</template>

<style scoped>
.dns-details, .dns-pagination { margin-top: 1rem; }
</style>
