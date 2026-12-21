<script lang="ts">
import type { components } from '../api/schema'

type Schemas = components['schemas']

export type Details =
  | { type: 'zone'; data: Schemas['DnsZoneView']; published: Schemas['DnsPublished'] | null; replicas?: Schemas['ReplicaView'][] }
  | { type: 'template'; data: Schemas['DnsTemplateView'] }

export type ZoneStatus = { label: string; tone: 'success' | 'warning' | 'danger' | 'info' }
</script>

<script setup lang="ts">
import { t } from '../i18n'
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
  get joining() { return t('joining') }, get serving() { return t('serving') }, get stale() { return t('stale') }, get draining() { return t('draining') }, get withdrawn() { return t('withdrawn') },
}
</script>

<template>
  <p v-if="detail.type === 'template'">{{ t('changesApplyToNewlyCreatedZones') }}</p>
  <p v-if="status"><StatusPill :tone="status.tone">{{ status.label }}</StatusPill></p>
  <p><strong>{{ t('nameserversNs') }}</strong> {{ detail.data.nameservers.join(', ') }}</p>
  <p v-if="detail.type === 'zone' && detail.published">
    <strong>{{ t('lastVerifiedSoaSerial') }}</strong> {{ detail.published.serial }}
  </p>
  <DataTable v-if="detail.type === 'zone' && detail.replicas?.length" :label="t('dnsReplicas')">
    <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('nameserver2') }}</th><th role="columnheader" scope="col">{{ t('soaSerial') }}</th><th role="columnheader" scope="col">{{ t('status') }}</th></tr></thead>
    <tbody role="rowgroup">
      <tr role="row" v-for="replica in detail.replicas" :key="replica.nameserver">
        <td role="cell" :data-label="t('nameserver2')">{{ replica.nameserver }}</td>
        <td role="cell" :data-label="t('soaSerial')">{{ replica.serial ?? t('awaitingVerification') }}</td>
        <td role="cell" :data-label="t('status')">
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
    <summary>{{ t('lastVerifiedRecords') }}</summary>
    <p><strong>{{ t('nameserversNs') }}</strong> {{ detail.published.nameservers.join(', ') }}</p>
    <DnsRecords :records="detail.published.records" :limit="0" :editable="false" :busy="false" button-label="" />
  </details>
  <DnsRecords
    :records="detail.data.records"
    :limit="detail.data.record_limit ?? 100"
    :editable="editable"
    :busy="busy"
    :button-label="detail.type === 'template' ? t('saveTemplate') : t('saveRecords')"
    @save="$emit('save', $event)"
  />
</template>
