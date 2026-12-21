<script setup lang="ts">
import { formatDate } from '../format'
import { t } from '../i18n'
import { ref, watch } from 'vue'

import type { components } from '../api/schema'
import { useResource } from '../resource'
import DataTable from './DataTable.vue'
import ResourceState from './PanelResourceState.vue'
import EmptyState from './EmptyState.vue'

const props = defineProps<{
  target: components['schemas']['UptimeRow']
  load: (target: string, before: number | undefined, signal: InstanceType<typeof globalThis.AbortController>['signal']) => Promise<components['schemas']['IncidentPage']>
}>()
defineEmits<{ close: [] }>()
const cursor = ref<number>()
const { data, pending, error, refresh } = useResource(
  (signal) => props.load(props.target.key, cursor.value, signal),
  t('couldNotLoadIncidents'),
)
watch(cursor, refresh)

function date(at: number) {
  return formatDate(at * 1000)
}
</script>

<template>
  <section aria-labelledby="uptime-incidents">
    <div class="actions">
      <h3 id="uptime-incidents">{{ t('incidentsForLabel', { label: target.label }) }}</h3>
      <button type="button" @click="$emit('close')">{{ t('closeIncidents') }}</button>
    </div>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="data?.items.length" :label="t('incidentsForLabel', { label: target.label })">
        <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('started') }}</th><th role="columnheader" scope="col">{{ t('ended') }}</th><th role="columnheader" scope="col">{{ t('reason') }}</th></tr></thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="incident in data.items" :key="incident.started_at">
            <td role="cell" :data-label="t('started')">{{ date(incident.started_at) }}</td>
            <td role="cell" :data-label="t('ended')">
              <template v-if="incident.ended_at !== null">
                {{ date(incident.ended_at) }}
                <span v-if="incident.recovery_observed === false">{{ t('lastObserved') }}</span>
              </template>
              <template v-else>{{ target.status === 'unknown' ? t('currentStateUnknown') : t('open') }}</template>
            </td>
            <td role="cell" :data-label="t('reason')">{{ incident.reason }}</td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else :title="t('noIncidentsRecorded')" />
      <div v-if="cursor || data?.next_before" class="actions">
        <button v-if="cursor" type="button" @click="cursor = undefined">{{ t('latestIncidents') }}</button>
        <button v-if="data?.next_before" type="button" @click="cursor = data.next_before">{{ t('olderIncidents') }}</button>
      </div>
    </ResourceState>
  </section>
</template>
