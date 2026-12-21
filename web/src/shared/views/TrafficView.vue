<script setup lang="ts">
import { formatDate, formatNumber } from '../format'
import { t } from '../i18n'
import { computed, ref, watch } from 'vue'

import { responseData, usePanelApi } from '../api/panel'
import type { components } from '../api/schema'
import DataTable from '../components/DataTable.vue'
import PageHeader from '../components/PageHeader.vue'
import EmptyState from '../components/EmptyState.vue'
import ResourceState from '../components/PanelResourceState.vue'
import { useResource } from '../resource'

const props = defineProps<{ siteId?: string }>()
const { role, client } = usePanelApi()
const sitesPath = role === 'admin' ? '/api/admin/traffic/sites' : '/api/client/traffic/sites'
const reportPath = role === 'admin' ? '/api/admin/traffic/sites/{id}' : '/api/client/traffic/sites/{id}'
const cursor = ref<string>()
const site = ref(props.siteId ?? '')
const now = new Date()
const months = Array.from({ length: 13 }, (_, index) => {
  const date = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - index, 1))
  return { value: date.toISOString().slice(0, 7), label: formatDate(date, { month: 'long', year: 'numeric', timeZone: 'UTC' }) }
})
const month = ref(months[0].value)
const sites = useResource(async (signal) => props.siteId ? null : responseData(await client.GET(sitesPath, {
  params: { query: { before_id: cursor.value } }, signal,
})), t('couldNotLoadSiteChoices'))
const { data: report, pending, error, refresh } = useResource(async (signal) => site.value
  ? responseData(await client.GET(reportPath, {
    params: { path: { id: site.value }, query: { month: month.value } }, signal,
  }))
  : null, t('couldNotLoadTheTrafficReport'))

watch(cursor, () => {
  site.value = ''
  void sites.refresh()
})
watch(sites.data, (data) => {
  if (!props.siteId && !data?.items.some(({ id }) => id === site.value)) site.value = data?.items[0]?.id ?? ''
})
watch([site, month], refresh)

type Metric = keyof components['schemas']['TrafficCounts']
const metrics = { get visits() { return t('visits') }, get pages() { return t('pages') }, get hits() { return t('hits') }, get bytes() { return t('bandwidth') } } satisfies Record<Metric, string>
const metric = ref<Metric>('hits')
const processedThrough = computed(() => report.value?.processed_through == null
  ? '' : formatDate(report.value.processed_through * 1000))
const collectionPending = computed(() => {
  const through = report.value?.processed_through
  if (through == null) return true
  const [year, calendarMonth] = month.value.split('-').map(Number)
  const monthEnd = Date.UTC(year, calendarMonth, 1) / 1000
  return through < monthEnd && through < (report.value?.collected_at ?? through)
})

function format(key: Metric, value: number) {
  if (key !== 'bytes') return formatNumber(value)
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', t('pib'), t('eib')]
  const index = Math.min(units.length - 1, Math.floor(Math.log2(Math.max(value, 1)) / 10))
  return `${formatNumber(value / 1024 ** index, { maximumFractionDigits: 1 })} ${units[index]}`
}

const days = computed(() => {
  const [year, calendarMonth] = month.value.split('-').map(Number)
  const count = new Date(Date.UTC(year, calendarMonth, 0)).getUTCDate()
  return Array.from({ length: count }, (_, index) => ({
    day: index + 1,
    counts: report.value?.days[String(index + 1)],
  }))
})
const peak = computed(() => Math.max(0, ...days.value.map(({ counts }) => counts?.[metric.value] ?? 0)))
const rankings = computed(() => report.value && [
  { title: t('topPages'), items: report.value.top_pages, heading: t('path'), count: t('pageViews') },
  { title: t('referrers'), items: report.value.referrers, heading: t('origin'), count: t('hits') },
  { title: t('userAgents'), items: report.value.user_agents, heading: t('userAgent'), count: t('hits') },
  ...(report.value.countries === null ? [] : [{
    title: t('countries'), items: report.value.countries, heading: t('countryCode'), count: t('hits'),
  }]),
  { title: t('httpStatusCodes'), items: Object.entries(report.value.statuses).map(([label, count]) => ({ label, count })), heading: t('statusCode'), count: t('hits') },
])
</script>

<template>
  <section aria-labelledby="traffic-heading">
    <PageHeader :title="t('trafficReports')" :description="t('reviewRequestsVisitsAndBandwidthBySite')" heading-id="traffic-heading" />
    <div class="card">
    <ResourceState :pending="sites.pending.value" :error="sites.error.value" @retry="sites.refresh">
      <div v-if="siteId || sites.data.value?.items.length" class="actions">
        <label v-if="!siteId" class="field">{{ t('site2') }}
          <select v-model="site">
            <option v-for="entry in sites.data.value?.items" :key="entry.id" :value="entry.id">{{ entry.domain }}</option>
          </select>
        </label>
        <label class="field">{{ t('reportMonth') }}
          <select v-model="month">
            <option v-for="entry in months" :key="entry.value" :value="entry.value">{{ entry.label }}</option>
          </select>
        </label>
      </div>
      <EmptyState v-else :title="t('noSitesToReport')" />
      <div v-if="cursor || sites.data.value?.next_before_id" class="actions">
        <button v-if="cursor" type="button" @click="cursor = undefined">{{ t('firstPage') }}</button>
        <button v-if="sites.data.value?.next_before_id" type="button" @click="cursor = sites.data.value?.next_before_id ?? undefined">{{ t('moreSites') }}</button>
      </div>
      <ResourceState v-if="site" :pending="pending" :error="error" @retry="refresh">
        <template v-if="report">
          <p v-if="processedThrough">{{ t('processedThroughProcessedthroughReportDaysUseUtc', { processedThrough }) }}</p>
          <EmptyState v-if="!report.totals.hits" :title="collectionPending ? t('trafficCollectionIsPending') : t('noTrafficRecordedForThisMonth')" />
          <template v-else>
            <p v-if="collectionPending">{{ t('trafficCollectionIsStillInProgress') }}</p>
            <dl class="traffic-totals">
              <div v-for="(name, key) in metrics" :key="key">
                <dt>{{ name }}</dt><dd>{{ format(key, report.totals[key]) }}</dd>
              </div>
              <div><dt>{{ t('estimatedUniqueVisitors') }}</dt><dd>{{ formatNumber(report.unique_visitors) }}</dd></div>
            </dl>
            <p v-if="report.visits_approximate">{{ t('visitsAreEstimatedForPeriodsWithHigh') }}</p>
            <label class="field">{{ t('dailyChart') }}
              <select v-model="metric">
                <option v-for="(name, key) in metrics" :key="key" :value="key">{{ name }}</option>
              </select>
            </label>
            <figure class="traffic-figure" role="img" :aria-label="t('dailyValueInUtcExactValuesAre', { value: metrics[metric].toLowerCase() })">
              <div class="traffic-plot">
                <div class="traffic-scale" aria-hidden="true"><span>{{ format(metric, peak) }}</span><span>{{ format(metric, 0) }}</span></div>
                <svg class="traffic-bars" :viewBox="`0 0 ${days.length * 10} 100`" preserveAspectRatio="none" aria-hidden="true">
                  <rect v-for="{ day, counts } in days" :key="day" class="traffic-bar"
                    :x="(day - 1) * 10" :y="100 - 100 * (counts?.[metric] ?? 0) / Math.max(peak, 1)"
                    width="8" :height="100 * (counts?.[metric] ?? 0) / Math.max(peak, 1)">
                    <title>{{ t('dayDayFormat', { day, format: format(metric, counts?.[metric] ?? 0) }) }}</title>
                  </rect>
                </svg>
              </div>
              <figcaption><span>{{ t('day1') }}</span><span>{{ t('dayLength', { length: days.length }) }}</span></figcaption>
            </figure>
            <details>
              <summary>{{ t('dailyTotals') }}</summary>
              <DataTable :label="t('dailyTraffic')">
                <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('dayUtc') }}</th><th role="columnheader" v-for="name in metrics" :key="name" scope="col">{{ name }}</th></tr></thead>
                <tbody role="rowgroup">
                  <tr role="row" v-for="{ day, counts } in days" :key="day">
                    <th role="rowheader" scope="row">{{ day }}</th>
                    <td role="cell" v-for="(name, key) in metrics" :key="key" :data-label="name">{{ format(key, counts?.[key] ?? 0) }}</td>
                  </tr>
                </tbody>
              </DataTable>
            </details>
            <div class="traffic-rankings">
              <section v-for="ranking in rankings" :key="ranking.title">
                <h3>{{ ranking.title }}</h3>
                <DataTable v-if="ranking.items.length" :label="ranking.title">
                  <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ ranking.heading }}</th><th role="columnheader" scope="col">{{ ranking.count }}</th></tr></thead>
                  <tbody role="rowgroup">
                    <tr role="row" v-for="{ label, count } in ranking.items" :key="label">
                      <th role="rowheader" scope="row" class="traffic-label">{{ label }}</th>
                      <td role="cell" :data-label="ranking.count">{{ formatNumber(count) }}</td>
                    </tr>
                  </tbody>
                </DataTable>
                <p v-else>{{ t('noDataRecorded') }}</p>
              </section>
            </div>
          </template>
        </template>
      </ResourceState>
    </ResourceState>
    </div>
  </section>
</template>

<style scoped>
.traffic-totals, .traffic-rankings { display: grid; gap: var(--space-4); }
.traffic-totals { grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); margin: var(--space-4) 0; }
.traffic-totals > div, .traffic-rankings > section { min-width: 0; }
.traffic-totals dt { color: var(--muted); }
.traffic-totals dd { margin: 0; font-size: 1.35rem; font-weight: 650; }
.traffic-rankings { grid-template-columns: repeat(auto-fit, minmax(min(100%, 20rem), 1fr)); margin-top: var(--space-5); }
.traffic-label { overflow-wrap: anywhere; }
.traffic-figure { margin: var(--space-4) 0; }
.traffic-plot { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: var(--space-2); }
.traffic-scale { display: flex; flex-direction: column; justify-content: space-between; color: var(--muted); }
.traffic-bars { display: block; width: 100%; height: 9rem; border-bottom: 1px solid var(--border); }
.traffic-bar { fill: var(--chart-primary); }
.traffic-figure figcaption { display: flex; justify-content: space-between; color: var(--muted); }
</style>
