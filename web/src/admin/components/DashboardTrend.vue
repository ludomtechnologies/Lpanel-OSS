<script setup lang="ts">
import { computed, ref, watchEffect } from 'vue'

import { contiguousPoints, formatMetric } from '../../shared/monitoring'
import { graphData } from '../dashboard'

const props = defineProps<{ title: string; data?: ReturnType<typeof graphData> }>()
const canvas = ref<globalThis.HTMLCanvasElement>()
const max = computed(() => Math.max(1, ...props.data?.series.flatMap(({ points }) => points.map(({ value }) => value)) ?? []))
const bytes = (value: number) => formatMetric('rate_bytes_per_s', value)
const time = (value: number) => new Date(value * 1000).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })

watchEffect(() => {
  const el = canvas.value
  const data = props.data
  const scale = max.value
  if (!data || typeof el?.getContext !== 'function') return
  const ctx = el.getContext('2d')
  if (!ctx) return
  const { width, height } = el
  const inset = 5
  const css = globalThis.getComputedStyle(el)
  const x = (at: number) => inset + (width - 2 * inset) * (at - data.start) / Math.max(1, data.end - data.start)
  const y = (value: number) => height - inset - (height - 2 * inset) * value / scale
  ctx.clearRect(0, 0, width, height)
  ctx.strokeStyle = css.getPropertyValue('--border').trim()
  for (const value of [0, scale / 2, scale]) {
    ctx.beginPath()
    ctx.moveTo(0, y(value))
    ctx.lineTo(width, y(value))
    ctx.stroke()
  }
  data.series.forEach(({ points }, index) => {
    ctx.strokeStyle = ctx.fillStyle = css.getPropertyValue(index ? '--success-text' : '--link').trim()
    ctx.lineWidth = 3
    ctx.setLineDash(index ? [8, 5] : [])
    for (const run of contiguousPoints(points, data.step)) {
      ctx.beginPath()
      run.forEach(({ at, value }, i) => i ? ctx.lineTo(x(at), y(value)) : ctx.moveTo(x(at), y(value)))
      if (run.length === 1) {
        ctx.arc(x(run[0].at), y(run[0].value), 3, 0, 2 * Math.PI)
        ctx.fill()
      } else ctx.stroke()
    }
  })
  ctx.setLineDash([])
}, { flush: 'post' })
</script>

<template>
  <figure v-if="data" class="dashboard-trend">
    <figcaption class="actions">
      <span v-for="(line, index) in data.series" :key="line.label" :class="['trend-legend', { dashed: index === 1 }]">
        {{ line.label }} · {{ bytes(line.points.at(-1)?.value ?? 0) }}
      </span>
    </figcaption>
    <div class="trend-plot">
      <div class="trend-axis" aria-hidden="true"><span>{{ bytes(max) }}</span><span>{{ bytes(max / 2) }}</span><span>0 B/s</span></div>
      <canvas ref="canvas" width="760" height="190" role="img"
        :aria-label="`${title} from ${time(data.start)} to ${time(data.end)}. Latest sample values are in the legend.`" />
    </div>
    <div class="trend-times"><span>{{ time(data.start) }}</span><span>{{ time(data.end) }}</span></div>
  </figure>
  <p v-else class="trend-empty">No samples yet for this period. Check back after monitoring has collected data.</p>
</template>

<style scoped>
.dashboard-trend { margin: 1rem 0 0; }
.trend-plot { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: .5rem; margin-top: .8rem; }
.trend-axis { display: flex; flex-direction: column; justify-content: space-between; text-align: right; }
.trend-times { display: flex; justify-content: space-between; gap: .5rem; margin-top: .5rem; }
.trend-times, .trend-axis, figcaption { font-size: .8rem; color: var(--muted); }
.trend-legend::before { content: ''; display: inline-block; width: 1rem; margin-right: .3rem; border-top: 3px solid var(--link); vertical-align: middle; }
.trend-legend.dashed::before { border-top: 3px dashed var(--success-text); }
canvas { width: 100%; height: clamp(8rem, 20vw, 12rem); }
.trend-empty { color: var(--muted); padding-block: 2rem; }
</style>
