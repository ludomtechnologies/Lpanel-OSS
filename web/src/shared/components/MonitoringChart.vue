<script setup lang="ts">
import { formatDate } from '../format'
import { t } from '../i18n'
import { computed, onMounted, onScopeDispose, ref, watchEffect } from 'vue'

import type { components } from '../api/schema'
import { contiguousPoints, describeMetric, formatMetric } from '../monitoring'

const props = defineProps<{ history: components['schemas']['MetricHistory'] }>()
const chart = ref<InstanceType<typeof globalThis.HTMLCanvasElement>>()
const selectedMetric = computed(() => props.history.metric ?? '')
const description = computed(() => describeMetric(selectedMetric.value))
const last = computed(() => props.history.points.at(-1)?.value)
const maximum = computed(() => {
  if (selectedMetric.value.startsWith('cpu.') || selectedMetric.value.endsWith('.percent')) return 100
  return Math.max(1, ...props.history.points.map(({ value }) => value))
})
function label(at: number) {
  return formatDate(at * 1000, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })
}

function draw() {
  const canvas = chart.value
  const history = props.history
  const scale = maximum.value
  if (typeof canvas?.getContext !== 'function') return
  const context = canvas.getContext('2d')
  if (!context) return
  const width = canvas.width
  const height = canvas.height
  const inset = 6
  const palette = globalThis.getComputedStyle(canvas.ownerDocument.documentElement)
  const y = (value: number) => height - inset - (height - 2 * inset) * value / scale
  const x = (at: number) => inset + (width - 2 * inset) * (at - history.start) / Math.max(1, history.end - history.start)

  context.clearRect(0, 0, width, height)
  context.strokeStyle = palette.getPropertyValue('--border').trim()
  for (const value of [0, scale / 2, scale]) {
    context.beginPath()
    context.moveTo(0, y(value))
    context.lineTo(width, y(value))
    context.stroke()
  }

  context.strokeStyle = context.fillStyle = palette.getPropertyValue('--chart-primary').trim()
  context.lineWidth = 2
  for (const run of contiguousPoints(history.points, history.step)) {
    context.beginPath()
    if (run.length === 1) {
      context.arc(x(run[0].at), y(run[0].value), 3, 0, 2 * Math.PI)
      context.fill()
    } else {
      run.forEach(({ at, value }, i) => {
        if (i === 0) context.moveTo(x(at), y(value))
        else context.lineTo(x(at), y(value))
      })
      context.stroke()
    }
  }
}

watchEffect(draw, { flush: 'post' })
let observer: globalThis.MutationObserver | undefined
onMounted(() => {
  if (!globalThis.MutationObserver) return
  observer = new globalThis.MutationObserver(draw)
  observer.observe(globalThis.document.documentElement, { attributeFilter: ['data-theme'] })
})
onScopeDispose(() => observer?.disconnect())
</script>

<template>
  <figure v-if="history.points.length" class="metric-figure">
    <figcaption>
      <strong>{{ description }}</strong>
      <span v-if="last !== undefined">{{ t('formatmetricInLatestBucket', { formatMetric: formatMetric(selectedMetric, last) }) }}</span>
    </figcaption>
    <div class="metric-plot">
      <div class="metric-scale" aria-hidden="true">
        <span>{{ formatMetric(selectedMetric, maximum) }}</span>
        <span>{{ formatMetric(selectedMetric, maximum / 2) }}</span>
        <span>{{ formatMetric(selectedMetric, 0) }}</span>
      </div>
      <canvas ref="chart" width="920" height="260" role="img" :aria-label="t('descriptionFromLabelToLabel2', { description, label: label(history.start), label2: label(history.end) })" />
      <div class="metric-time" aria-hidden="true">
        <time :datetime="new Date(history.start * 1000).toISOString()">{{ label(history.start) }}</time>
        <time :datetime="new Date(history.end * 1000).toISOString()">{{ label(history.end) }}</time>
      </div>
    </div>
  </figure>
  <p v-else>{{ t('noSamplesForTheSelectedPeriod') }}</p>
</template>

<style scoped>
.metric-figure { margin: 1rem 0 0; }
figcaption, .metric-time { display: flex; gap: 0.5rem; justify-content: space-between; }
.metric-plot { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 0.5rem; margin-top: 1rem; }
.metric-scale { display: flex; flex-direction: column; justify-content: space-between; text-align: right; }
canvas { width: 100%; height: clamp(10rem, 25vw, 16rem); }
.metric-time { grid-column: 2; }
.metric-scale, .metric-time, figcaption span { font-size: 0.875rem; }
</style>
