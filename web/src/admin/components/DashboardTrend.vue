<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, watchEffect } from 'vue'

import { contiguousPoints } from '../../shared/monitoring'
import type { graphData } from '../dashboard'

const props = defineProps<{ title: string; unit: '%' | 'Mbit/s' | 'MB/s'; data?: ReturnType<typeof graphData> }>()
const canvas = ref<globalThis.HTMLCanvasElement>()
const units = (value: number) => props.unit === 'Mbit/s' ? value / 125_000 : props.unit === 'MB/s' ? value / 1_000_000 : value
const number = new Intl.NumberFormat(undefined, { maximumFractionDigits: 3 })
const axisValue = (value: number) => `${number.format(value)}${props.unit === '%' ? '%' : ' ' + props.unit}`
const max = computed(() => {
  if (props.unit === '%') return 100
  const peak = Math.max(0.002, ...props.data?.series.flatMap(({ points }) => points.map(({ value }) => units(value))) ?? [])
  const magnitude = 10 ** Math.floor(Math.log10(peak))
  return (peak / magnitude <= 2 ? 2 : peak / magnitude <= 5 ? 5 : 10) * magnitude
})
const time = (value: number) => new Date(value * 1000).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })

function draw() {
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
      run.forEach(({ at, value }, i) => i ? ctx.lineTo(x(at), y(units(value))) : ctx.moveTo(x(at), y(units(value))))
      if (run.length === 1) {
        ctx.arc(x(run[0].at), y(units(run[0].value)), 3, 0, 2 * Math.PI)
        ctx.fill()
      } else ctx.stroke()
    }
  })
  ctx.setLineDash([])
}
watchEffect(draw, { flush: 'post' })
let themeObserver: globalThis.MutationObserver | undefined
onMounted(() => {
  if (!globalThis.MutationObserver) return
  themeObserver = new globalThis.MutationObserver(draw)
  themeObserver.observe(globalThis.document.documentElement, { attributes: true, attributeFilter: ['data-theme'] })
})
onScopeDispose(() => themeObserver?.disconnect())
</script>

<template>
  <figure v-if="data" class="dashboard-trend">
    <figcaption class="actions">
      <span v-for="(line, index) in data.series" :key="line.label" :class="['trend-legend', { dashed: index === 1 }]">
        {{ line.label }} · {{ axisValue(units(line.points.at(-1)?.value ?? 0)) }}
      </span>
    </figcaption>
    <div class="trend-plot">
      <div class="trend-axis" aria-hidden="true"><span>{{ axisValue(max) }}</span><span>{{ axisValue(max / 2) }}</span><span>{{ axisValue(0) }}</span></div>
      <canvas ref="canvas" width="760" height="180" role="img"
        :aria-label="`${title} from ${time(data.start)} to ${time(data.end)}. Latest sample values are in the legend.`" />
    </div>
    <div class="trend-times"><span>{{ time(data.start) }}</span><span>{{ time(data.end) }}</span></div>
  </figure>
  <p v-else class="trend-empty">No samples yet for this period. Check back after monitoring has collected data.</p>
</template>

<style scoped>
.dashboard-trend { margin: .55rem 0 0; }
.trend-plot { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: .5rem; margin-top: .8rem; }
.trend-axis { display: flex; flex-direction: column; justify-content: space-between; text-align: right; }
.trend-times { display: flex; justify-content: space-between; gap: .5rem; margin-top: .5rem; }
.trend-times, .trend-axis, figcaption { font-size: .8rem; color: var(--muted); }
.trend-legend::before { content: ''; display: inline-block; width: 1rem; margin-right: .3rem; border-top: 3px solid var(--link); vertical-align: middle; }
.trend-legend.dashed::before { border-top: 3px dashed var(--success-text); }
canvas { width: 100%; height: 6.5rem; }
.trend-empty { color: var(--muted); padding-block: .8rem; margin: 0; }
</style>
