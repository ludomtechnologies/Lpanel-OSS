<script setup lang="ts">
import { t } from '../../shared/i18n'

import { computed } from 'vue'

import type { AdminSchema } from '../api'
import { contiguousPoints } from '../../shared/monitoring'

const props = defineProps<{
  label: string; reading: string; detail: string; description: string
  points?: AdminSchema['MetricPoint'][]; start?: number; step?: number; rate?: boolean
}>()

const runs = computed(() => {
  const step = props.step ?? 15
  const start = props.start ?? 0
  const points = props.points ?? []
  const max = Math.max(props.rate ? 1 : 100, ...points.map(({ value }) => value))
  return contiguousPoints(points, step).map((run) => run.map(({ at, value }) => ({
    x: 120 * (at - start) / (59 * step),
    y: 28 - 24 * value / max,
  })))
})
</script>

<template>
  <article class="status-reading">
    <h3>{{ label }}</h3>
    <strong>{{ reading }}</strong>
    <small>{{ detail }}</small>
    <svg v-if="runs.length" viewBox="-2 0 124 32" preserveAspectRatio="none" role="img" :aria-label="description">
      <line x1="0" x2="120" y1="28" y2="28" vector-effect="non-scaling-stroke" />
      <polyline v-for="(run, index) in runs" :key="index" :points="run.map(({ x, y }) => x + ',' + y).join(' ')" vector-effect="non-scaling-stroke" />
      <line v-for="(run, index) in runs.filter((items) => items.length === 1)" :key="'point' + index"
        class="spark-point" :x1="run[0].x" :x2="run[0].x" :y1="run[0].y" :y2="run[0].y" vector-effect="non-scaling-stroke" />
    </svg>
    <small v-else class="spark-empty">{{ t('noRecentSamples') }}</small>
  </article>
</template>

<style scoped>
.status-reading { display: grid; grid-template-rows: auto auto 1fr 2rem; align-items: start; gap: var(--space-1);
  padding: var(--space-3); min-width: 0; border: 1px solid var(--border); border-radius: var(--radius-surface); background: var(--subtle); }
.status-reading h3 { font-size: var(--text-sm); }
.status-reading strong { font-size: 1.25rem; font-variant-numeric: tabular-nums; line-height: 1.2; }
.status-reading small { color: var(--muted); font-size: var(--text-xs); }
.status-reading svg { width: 100%; height: 100%; }
.status-reading line { stroke: var(--border); }
.status-reading polyline, .status-reading .spark-point { fill: none; stroke: var(--chart-primary); stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
.status-reading .spark-point { stroke-width: 4; }
.spark-empty { align-self: center; }
</style>
