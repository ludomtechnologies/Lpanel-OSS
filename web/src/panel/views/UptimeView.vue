<script setup lang="ts">
import PageHeader from '../../shared/components/PageHeader.vue'
import UptimeReport from '../../shared/components/UptimeReport.vue'
import { useClientApi } from '../api'

const api = useClientApi()
</script>

<template>
  <section>
    <PageHeader title="Site uptime" description="Review availability and incidents for your sites.">
      <RouterLink class="button-link" :to="{ name: 'sites' }">Back to sites</RouterLink>
    </PageHeader>
    <div class="client-surface">
      <UptimeReport :load="api.uptimeReport" :load-incidents="api.uptimeIncidents" />
    </div>
  </section>
</template>
