<script setup lang="ts">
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
  'Could not load live Guard activity.', { keepDataOnError: true },
)
const read = () => { if (!pending.value && !globalThis.document?.hidden) void refresh() }
useVisiblePolling(read, 3_000)
const format = new Intl.NumberFormat()
const threatTrend = computed(() => {
  const days = data.value?.days ?? []
  if (!days.some(({ count }) => count > 0)) return
  const step = 86400
  const points = days.map(({ at, count }) => ({ at, value: count }))
  return {
    start: points[0].at, end: points.at(-1)!.at, step,
    series: [{ label: 'Findings', latest: points.at(-1)!.value, points }],
  }
})
function progress(value: unknown) {
  return typeof value === 'number' ? format.format(value) : '—'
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
              <p>Protection status</p>
              <h2>{{ protectionStatus(policy, data.last_scan?.status === 'failed', hasThreats).label }}</h2>
              <div class="actions">
                <StatusPill :tone="policy?.scheduled ? 'success' : undefined">Scheduled {{ policy?.scheduled ? 'on' : policy ? 'off' : '—' }}</StatusPill>
                <StatusPill :tone="policy?.on_upload ? 'success' : undefined">On-upload {{ policy?.on_upload ? 'on' : policy ? 'off' : '—' }}</StatusPill>
              </div>
            </div>
            <div class="protection-scan">
              <p v-if="data.last_scan?.finished_at">
                Last scan {{ relativeTime(data.last_scan.finished_at) }}
                <small :title="formatDate(data.last_scan.finished_at)">{{ data.last_scan_account ?? 'Account removed' }} · {{ data.last_scan.status === 'ok' ? 'Complete' : 'Failed' }}</small>
              </p>
              <p v-else>No account scan completed yet.</p>
              <p v-if="data.last_scan?.result?.clamav">YARA rules · ClamAV {{ data.last_scan.result.clamav }}</p>
              <div class="actions">
                <button id="scan-account" type="button" class="primary" :disabled="scanDisabled" @click="scan"><Radar :size="16" aria-hidden="true" /> Scan now</button>
                <a href="#guard-account">{{ accountName ? 'Account: ' + accountName : 'Choose account' }}</a>
              </div>
            </div>
          </section>

          <section v-if="data.active.length || data.queued" class="admin-surface guard-live">
            <div class="section-heading"><h2>Scan progress</h2><StatusPill tone="info">{{ data.active.length ? 'Scanning' : 'Queued' }}</StatusPill></div>
            <p v-if="data.queued">{{ format.format(data.queued) }} awaiting scan</p>
            <article v-for="{ job, account, findings } in data.active" :key="job.id" class="guard-progress">
              <div><strong>{{ account ?? 'Account removed' }}</strong>
                <small v-if="job.result?.observed_at">Last checkpoint {{ relativeTime(String(job.result.observed_at)) }}</small>
              </div>
              <progress aria-label="Account scan in progress" />
              <div v-if="job.result?.last_path"><small>Last inspected</small><code><bdi>{{ job.result.last_path }}</bdi></code></div>
              <dl>
                <div><dt>Files scanned</dt><dd>{{ progress(job.result?.scanned) }}</dd></div>
                <div><dt>Findings recorded during scan</dt><dd>{{ progress(findings) }}</dd></div>
                <div><dt>Speed</dt><dd>{{ job.result?.files_per_second == null ? '—' : progress(job.result.files_per_second) + ' files/s' }}</dd></div>
              </dl>
            </article>
          </section>

          <div class="guard-kpis">
            <StatTile label="Files scanned" :value="format.format(data.files_24h)" :icon="Radar" :hint="`Account scans · 24h / ${format.format(data.files_7d)} in 7d`" />
            <StatTile label="Threats found" :value="format.format(data.threats)" :icon="ShieldAlert" hint="Last 7 days · recorded findings" />
            <StatTile label="Quarantined" :value="format.format(data.quarantined)" :icon="Archive" hint="Last 7 days · unique files" />
            <StatTile label="Restored" :value="format.format(data.restored)" :icon="RotateCcw" hint="Last 7 days · includes recovered files" />
          </div>

          <div class="guard-analysis">
            <section class="admin-surface guard-history">
              <h2>Threats over time</h2>
              <DashboardTrend v-if="threatTrend" title="Threats over time" time-zone="UTC" unit="findings" :data="threatTrend" />
              <EmptyState v-else title="No threats found" description="No Guard findings were recorded in the last seven days." />
            </section>
            <section class="admin-surface guard-feed">
              <div class="section-heading"><h2>Recent activity</h2><StatusPill tone="success">Live</StatusPill></div>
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
              <p v-else>No recent Guard activity.</p>
            </section>
          </div>

          <div class="guard-analysis guard-breakdown">
            <section class="admin-surface">
              <h2>Top affected accounts</h2>
              <dl v-if="data.accounts.length"><template v-for="item in data.accounts" :key="item.label"><dt>{{ item.label }}</dt><dd>{{ format.format(item.count) }}</dd></template></dl>
              <p v-else>No accounts had recorded findings in the last seven days.</p>
            </section>
            <section class="admin-surface">
              <h2>Threat types</h2>
              <dl v-if="data.rules.length"><template v-for="item in data.rules" :key="item.label"><dt><code>{{ item.label }}</code></dt><dd>{{ format.format(item.count) }}</dd></template></dl>
              <p v-else>No detection rules recorded in the last seven days.</p>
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
