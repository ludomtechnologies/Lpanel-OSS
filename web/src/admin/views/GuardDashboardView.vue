<script setup lang="ts">
import { formatNumber } from '../../shared/format'
import { t } from '../../shared/i18n'

import { Activity, Archive, Radar, RotateCcw, ShieldAlert, ShieldCheck, ShieldOff, ShieldQuestionMark } from '@lucide/vue'
import { computed } from 'vue'

import EmptyState from '../../shared/components/EmptyState.vue'
import GuardView from '../../shared/components/GuardView.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatTile from '../../shared/components/StatTile.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { formatDate, useResource } from '../../shared/resource'
import { useVisiblePolling } from '../../shared/visible-polling'
import { relativeTime } from '../activity'
import { useAdminApi } from '../api'
import DashboardTrend from '../components/DashboardTrend.vue'
import { guardEventLabels, protectionStatus } from '../guard-dashboard'

const api = useAdminApi()
const { data, pending, error, refresh } = useResource(
  (signal) => globalThis.document?.hidden ? Promise.resolve(null) :
    api.guardDashboard(globalThis.AbortSignal.any([signal, globalThis.AbortSignal.timeout(9_000)])),
  () => t('couldNotLoadLiveGuardActivity'), { keepDataOnError: true },
)
const read = () => { if (!pending.value && !globalThis.document?.hidden) void refresh() }
useVisiblePolling(read, 3_000)
const threatTrend = computed(() => {
  const days = data.value?.days ?? []
  if (!days.some(({ count }) => count > 0)) return
  const step = 86400
  const points = days.map(({ at, count }) => ({ at, value: count }))
  return {
    start: points[0].at, end: points.at(-1)!.at, step,
    series: [{ label: t('findings'), latest: points.at(-1)!.value, points }],
  }
})
function progress(value: unknown) {
  return typeof value === 'number' ? formatNumber(value) : '—'
}
</script>

<template>
  <GuardView @changed="read">
    <template #dashboard="{ policy, hasThreats, accountName, scan, scanDisabled }">
      <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
        <div v-if="data" class="guard-dashboard">
          <section class="admin-surface protection-hero" :data-tone="protectionStatus(policy, data.last_scan?.status === 'failed', hasThreats).tone">
            <span class="protection-icon" aria-hidden="true">
              <ShieldOff v-if="policy && !policy.scheduled && !policy.on_upload" :size="36" />
              <ShieldAlert v-else-if="hasThreats || data.last_scan?.status === 'failed'" :size="36" />
              <ShieldQuestionMark v-else-if="!policy || !policy.quarantine.length" :size="36" />
              <ShieldCheck v-else :size="36" />
            </span>
            <div class="protection-heading">
              <p>{{ t('protectionStatus') }}</p>
              <h2>{{ protectionStatus(policy, data.last_scan?.status === 'failed', hasThreats).label }}</h2>
              <div class="actions">
                <StatusPill :tone="policy?.scheduled ? 'success' : undefined">{{ t('scheduled') }} {{ policy?.scheduled ? t('on2') : policy ? t('off2') : '—' }}</StatusPill>
                <StatusPill :tone="policy?.on_upload ? 'success' : undefined">{{ t('onUpload') }} {{ policy?.on_upload ? t('on2') : policy ? t('off2') : '—' }}</StatusPill>
              </div>
            </div>
            <div class="protection-scan">
              <p v-if="data.last_scan?.finished_at">
                {{ t('lastScanValue', { value: relativeTime(data.last_scan.finished_at) }) }}
                <small :title="formatDate(data.last_scan.finished_at)">{{ data.last_scan_account ?? t('accountRemoved') }} · {{ data.last_scan.status === 'ok' ? t('complete') : t('failed') }}</small>
              </p>
              <p v-else>{{ t('noAccountScanCompletedYet') }}</p>
              <p v-if="data.last_scan?.result?.clamav">{{ t('yaraRulesClamavClamav', { clamav: data.last_scan.result.clamav }) }}</p>
              <div class="actions">
                <button id="scan-account" type="button" class="primary" :disabled="scanDisabled" @click="scan"><Radar :size="16" aria-hidden="true" /> {{ t('scanNow') }}</button>
                <a href="#guard-account">{{ accountName ? t('account2') + accountName : t('chooseAccount') }}</a>
              </div>
            </div>
          </section>

          <section v-if="data.active.length || data.queued" class="admin-surface guard-live">
            <div class="section-heading"><h2>{{ t('scanProgress') }}</h2><StatusPill tone="info">{{ data.active.length ? t('scanning') : t('queued') }}</StatusPill></div>
            <p v-if="data.queued">{{ t('valueAwaitingScan', { value: formatNumber(data.queued) }) }}</p>
            <article v-for="{ job, account, findings } in data.active" :key="job.id" class="guard-progress">
              <div><strong>{{ account ?? t('accountRemoved') }}</strong>
                <small v-if="job.result?.observed_at">{{ t('lastCheckpointValue', { value: relativeTime(String(job.result.observed_at)) }) }}</small>
              </div>
              <progress :aria-label="t('accountScanInProgress')" />
              <div v-if="job.result?.last_path"><small>{{ t('lastInspected') }}</small><code><bdi>{{ job.result.last_path }}</bdi></code></div>
              <dl>
                <div><dt>{{ t('filesScanned') }}</dt><dd>{{ progress(job.result?.scanned) }}</dd></div>
                <div><dt>{{ t('findingsRecordedDuringScan') }}</dt><dd>{{ progress(findings) }}</dd></div>
                <div><dt>{{ t('speed') }}</dt><dd>{{ job.result?.files_per_second == null ? '—' : progress(job.result.files_per_second) + t('filesS') }}</dd></div>
              </dl>
            </article>
          </section>

          <div class="guard-kpis">
            <StatTile :label="t('filesScanned')" :value="formatNumber(data.files_24h)" :icon="Radar" :hint="t('accountScans24hValueIn7d', { value: formatNumber(data.files_7d) })" />
            <StatTile :label="t('threatsFound')" :value="formatNumber(data.threats)" :icon="ShieldAlert" :hint="t('last7DaysRecordedFindings')" />
            <StatTile :label="t('quarantined')" :value="formatNumber(data.quarantined)" :icon="Archive" :hint="t('last7DaysUniqueFiles')" />
            <StatTile :label="t('restored')" :value="formatNumber(data.restored)" :icon="RotateCcw" :hint="t('last7DaysIncludesRecoveredFiles')" />
          </div>

          <div class="guard-analysis">
            <section class="admin-surface guard-history">
              <h2>{{ t('threatsOverTime') }}</h2>
              <DashboardTrend v-if="threatTrend" :title="t('threatsOverTime')" time-zone="UTC" unit="findings" :data="threatTrend" />
              <EmptyState v-else :title="t('noThreatsFound')" :description="t('noGuardFindingsWereRecordedInTheLastSeven')" />
            </section>
            <section class="admin-surface guard-feed">
              <div class="section-heading"><h2>{{ t('recentActivity') }}</h2><StatusPill tone="success">{{ t('live') }}</StatusPill></div>
              <ol v-if="data.activity.length">
                <li v-for="event in data.activity" :key="event.id">
                  <Activity :size="16" aria-hidden="true" />
                  <div>
                    <strong>{{ guardEventLabels[event.action] ?? event.action }}</strong>
                    <span v-if="event.account">{{ event.account }}</span><code v-if="event.path"><bdi>{{ event.path }}</bdi></code>
                  </div>
                  <time :datetime="event.at" :title="formatDate(event.at)">{{ relativeTime(event.at) }}</time>
                </li>
              </ol>
              <p v-else>{{ t('noRecentGuardActivity') }}</p>
            </section>
          </div>

          <div class="guard-analysis guard-breakdown">
            <section class="admin-surface">
              <h2>{{ t('topAffectedAccounts') }}</h2>
              <dl v-if="data.accounts.length"><template v-for="item in data.accounts" :key="item.label"><dt>{{ item.label }}</dt><dd>{{ formatNumber(item.count) }}</dd></template></dl>
              <p v-else>{{ t('noAccountsHadRecordedFindingsInTheLastSeven') }}</p>
            </section>
            <section class="admin-surface">
              <h2>{{ t('threatTypes') }}</h2>
              <dl v-if="data.rules.length"><template v-for="item in data.rules" :key="item.label"><dt><code>{{ item.label }}</code></dt><dd>{{ formatNumber(item.count) }}</dd></template></dl>
              <p v-else>{{ t('noDetectionRulesRecordedInTheLastSevenDays') }}</p>
            </section>
          </div>
        </div>
      </ResourceState>
    </template>
  </GuardView>
</template>

<style scoped>
.guard-dashboard { display: grid; gap: var(--space-4); }
.guard-dashboard .admin-surface { margin: 0; }
.protection-hero { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-4); padding: clamp(1rem, 2.6vw, 1.75rem); border-inline-start: .25rem solid var(--protection-text, var(--border)); }
.protection-hero[data-tone='success'] { --protection-bg: var(--success-bg); --protection-text: var(--success-text); }
.protection-hero[data-tone='warning'] { --protection-bg: var(--warning-bg); --protection-text: var(--warning-text); }
.protection-hero[data-tone='danger'] { --protection-bg: var(--danger-bg); --protection-text: var(--danger-text); }
.protection-icon { display: grid; place-items: center; width: 4rem; aspect-ratio: 1; background: var(--protection-bg, var(--subtle)); color: var(--protection-text, var(--muted)); border-radius: var(--radius-circle); }
.protection-heading { display: grid; gap: var(--space-1); }
.protection-heading h2 { font-size: clamp(1.45rem, 3.2vw, 2rem); }
.protection-heading p, .protection-scan p, .guard-progress small, .guard-feed time { color: var(--muted); margin: 0; }
.protection-scan { margin-inline-start: auto; display: grid; gap: var(--space-2); }
.protection-scan small { display: block; }
.guard-kpis, .guard-analysis { display: grid; gap: var(--space-3); grid-template-columns: repeat(auto-fit, minmax(min(100%, 11rem), 1fr)); }
.guard-analysis { grid-template-columns: repeat(auto-fit, minmax(min(100%, 24rem), 1fr)); }
.guard-analysis h2, .guard-live h2 { font-size: var(--text-lg); }
.guard-history { display: flex; flex-direction: column; gap: var(--space-3); }
.guard-history :deep(.trend-frame) { min-height: 12rem; }
.guard-feed ol { list-style: none; margin: var(--space-3) 0 0; padding: 0; max-height: 18rem; overflow: auto; }
.guard-feed li { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; align-items: start; gap: var(--space-2); padding: var(--space-2) 0; border-top: 1px solid var(--border); }
.guard-feed li > svg { color: var(--muted); }
.guard-feed li span, .guard-feed li code { display: block; }
.guard-feed time, .guard-feed span { font-size: var(--text-xs); }
.guard-feed code, .guard-progress code { overflow-wrap: anywhere; }
.guard-breakdown dl { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: var(--space-2); }
.guard-breakdown dd, .guard-progress dd { margin: 0; font-weight: 650; }
.guard-progress { display: grid; gap: var(--space-2); padding-top: var(--space-3); }
.guard-progress > div { display: flex; flex-wrap: wrap; gap: var(--space-2); }
.guard-progress progress { width: 100%; height: .6rem; accent-color: var(--accent); }
.guard-progress dl { display: flex; flex-wrap: wrap; gap: var(--space-3); margin: 0; }
.guard-progress dl div { min-width: 7rem; }
.guard-progress dt { color: var(--muted); font-size: var(--text-xs); }
@media (max-width: 680px) { .protection-scan { margin-inline-start: 0; flex-basis: 100%; } }
</style>
