<script setup lang="ts">
import PageHeader from '../../shared/components/PageHeader.vue'
import UptimeReport from '../../shared/components/UptimeReport.vue'
import { useClientApi } from '../api'

const props = defineProps<{ siteId?: number }>()
const api = useClientApi()

const load: typeof api.uptimeReport = (month, before, signal) => props.siteId === undefined
  ? api.uptimeReport(month, before, signal)
  : api.siteUptimeReport(props.siteId, month, signal)
</script>

<template>
  <section>
    <PageHeader v-if="siteId === undefined" title="Site uptime" description="Review availability and incidents for your sites.">
      <RouterLink class="button-link" :to="{ name: 'sites' }">Back to sites</RouterLink>
    </PageHeader>
    <div class="client-surface">
      <UptimeReport :load="load" :load-incidents="api.uptimeIncidents" />
    </div>
  </section>
</template>
