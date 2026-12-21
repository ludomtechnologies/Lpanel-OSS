<script lang="ts">
import type { components } from '../api/schema'

type Schemas = components['schemas']

export type Details =
  | { type: 'zone'; data: Schemas['DnsZoneView']; published: Schemas['DnsPublished'] | null; replicas?: Schemas['ReplicaView'][] }
  | { type: 'template'; data: Schemas['DnsTemplateView'] }

export type ZoneStatus = { label: string; tone: 'success' | 'warning' | 'danger' | 'info' }
</script>

<script setup lang="ts">
import DataTable from '../components/DataTable.vue'
import DnsRecords from '../components/DnsRecords.vue'
import DnssecSettings from '../components/DnssecSettings.vue'
import StatusPill from '../components/StatusPill.vue'

defineProps<{ detail: Details; status?: ZoneStatus; admin: boolean; editable: boolean; busy: boolean }>()
defineEmits<{
  save: [records: Schemas['DnsRecord'][]]
  changeDnssec: [request: Schemas['DnssecEnable'] | Schemas['DnssecDisable']]
}>()

const replicaLabels: Record<Schemas['ReplicaView']['status'], string> = {
  joining: 'Joining', serving: 'Serving', stale: 'Stale', draining: 'Draining', withdrawn: 'Withdrawn',
}
</script>

<template>
  <p v-if="detail.type === 'template'">Changes apply to newly created zones.</p>
  <p v-if="status"><StatusPill :tone="status.tone">{{ status.label }}</StatusPill></p>
  <p><strong>Nameservers (NS)</strong> {{ detail.data.nameservers.join(', ') }}</p>
  <p v-if="detail.type === 'zone' && detail.published">
    <strong>Last verified SOA serial</strong> {{ detail.published.serial }}
  </p>
  <DataTable v-if="detail.type === 'zone' && detail.replicas?.length" label="DNS replicas">
    <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Nameserver</th><th role="columnheader" scope="col">SOA serial</th><th role="columnheader" scope="col">Status</th></tr></thead>
    <tbody role="rowgroup">
      <tr role="row" v-for="replica in detail.replicas" :key="replica.nameserver">
        <td role="cell" data-label="Nameserver">{{ replica.nameserver }}</td>
        <td role="cell" data-label="SOA serial">{{ replica.serial ?? 'Awaiting verification' }}</td>
        <td role="cell" data-label="Status">
          <StatusPill :tone="replica.status === 'serving' ? 'success' : replica.error ? 'danger' : 'info'">{{ replicaLabels[replica.status] }}</StatusPill>
          <p v-if="replica.error">{{ replica.error }}</p>
        </td>
      </tr>
    </tbody>
  </DataTable>
  <DnssecSettings
    v-if="detail.type === 'zone' && detail.data.dnssec"
    :key="detail.data.domain"
    :zone="detail.data"
    :admin="admin"
    :published="Boolean(detail.published)"
    :busy="busy"
    @change="$emit('changeDnssec', $event)"
  />
  <details v-if="detail.type === 'zone' && detail.published && detail.data.status !== 'published'">
    <summary>Last verified records</summary>
    <p><strong>Nameservers (NS)</strong> {{ detail.published.nameservers.join(', ') }}</p>
    <DnsRecords :records="detail.published.records" :limit="0" :editable="false" :busy="false" button-label="" />
  </details>
  <DnsRecords
    :records="detail.data.records"
    :limit="detail.data.record_limit ?? 100"
    :editable="editable"
    :busy="busy"
    :button-label="detail.type === 'template' ? 'Save template' : 'Save records'"
    @save="$emit('save', $event)"
  />
</template>
