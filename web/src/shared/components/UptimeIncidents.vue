<script setup lang="ts">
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
  'Could not load incidents.',
)
watch(cursor, refresh)

function date(at: number) {
  return new Date(at * 1000).toLocaleString()
}
</script>

<template>
  <section aria-labelledby="uptime-incidents">
    <div class="actions">
      <h3 id="uptime-incidents">Incidents for {{ target.label }}</h3>
      <button type="button" @click="$emit('close')">Close incidents</button>
    </div>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="data?.items.length" :label="`Incidents for ${target.label}`">
        <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Started</th><th role="columnheader" scope="col">Ended</th><th role="columnheader" scope="col">Reason</th></tr></thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="incident in data.items" :key="incident.started_at">
            <td role="cell" data-label="Started">{{ date(incident.started_at) }}</td>
            <td role="cell" data-label="Ended">
              <template v-if="incident.ended_at !== null">
                {{ date(incident.ended_at) }}
                <span v-if="incident.recovery_observed === false">(last observed)</span>
              </template>
              <template v-else>{{ target.status === 'unknown' ? 'Current state unknown' : 'Open' }}</template>
            </td>
            <td role="cell" data-label="Reason">{{ incident.reason }}</td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else title="No incidents recorded." />
      <div v-if="cursor || data?.next_before" class="actions">
        <button v-if="cursor" type="button" @click="cursor = undefined">Latest incidents</button>
        <button v-if="data?.next_before" type="button" @click="cursor = data.next_before">Older incidents</button>
      </div>
    </ResourceState>
  </section>
</template>
