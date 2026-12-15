<script setup lang="ts">
import PageHeader from '../../shared/components/PageHeader.vue'
import UptimeReport from '../../shared/components/UptimeReport.vue'
import { useClientApi } from '../api'

const props = defineProps<{ siteId?: number }>()
const api = useClientApi()

const load: typeof api.uptimeReport = async (month, before, signal) => {
  if (props.siteId === undefined) return api.uptimeReport(month, before, signal)
  // The report is ordered by descending ID and uses an exclusive cursor.
  const cursor = Number.isSafeInteger(props.siteId + 1) ? String(props.siteId + 1) : undefined
  const report = await api.uptimeReport(month, cursor, signal)
  return { ...report, sites: report.sites.filter(({ key }) => key === `site:${props.siteId}`), next_before_id: null }
}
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
