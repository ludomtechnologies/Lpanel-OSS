<script setup lang="ts">
import { t } from '../../shared/i18n'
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
    <PageHeader v-if="siteId === undefined" :title="t('siteUptime')" :description="t('reviewAvailabilityAndIncidentsForYourSites')">
      <RouterLink class="button-link" :to="{ name: 'sites' }">{{ t('backToSites') }}</RouterLink>
    </PageHeader>
    <div class="client-surface">
      <UptimeReport :load="load" :load-incidents="api.uptimeIncidents" />
    </div>
  </section>
</template>
