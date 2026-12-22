<script setup lang="ts">
import { formatDate, formatNumber } from '../../shared/format'
import { t } from '../../shared/i18n'

import { computed, ref, useId, watch } from 'vue'

import { chartValue, type ChartUnit, type graphData } from '../dashboard'

const props = defineProps<{ title: string; unit: ChartUnit; timeZone?: string; data?: ReturnType<typeof graphData> }>()
const plot = ref<globalThis.HTMLDivElement>()
const active = ref<number>()
const keyboard = ref(false)
const instructions = useId()

// Keep existing SVG coordinates stable as the viewBox slides over the latest buckets.
const origin = ref<number>()
watch(() => props.data?.start, (start) => { if (origin.value === undefined) origin.value = start }, { immediate: true })
const x = (at: number) => at - (origin.value ?? 0)
const formatted = (value: number) => formatNumber(value, { maximumFractionDigits: 3 }) + (props.unit === '%' ? '%' : props.unit === 'load' || props.unit === 'findings' ? '' : ' ' + props.unit)
const exactTime = (at: number) => formatDate(at * 1000, { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23', timeZone: props.timeZone })
const shortTime = (at: number) => formatDate(at * 1000, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone: props.timeZone })
const shortDate = (at: number) => formatDate(at * 1000, { month: 'short', day: 'numeric', timeZone: props.timeZone })
const fullDate = (at: number) => formatDate(at * 1000, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23', timeZone: props.timeZone })

const scale = computed(() => {
  if (props.unit === '%') return 100
  if (props.unit === 'findings') return 4 * Math.ceil(Math.max(1, ...props.data?.series.flatMap(({ points }) => points.map(({ value }) => value)) ?? []) / 4)
  const peak = Math.max(.004, ...props.data?.series.flatMap(({ points }) => points.map(({ value }) => chartValue(value, props.unit))) ?? [])
  const magnitude = 10 ** Math.floor(Math.log10(peak / 4))
  const interval = [1, 2, 2.5, 5, 10].find((value) => value * magnitude * 4 >= peak) ?? 10
  return interval * magnitude * 4
})
const ticks = computed(() => [1, .75, .5, .25, 0].map((fraction) => formatted(fraction * scale.value)))
const y = (value: number) => 100 - 100 * chartValue(value, props.unit) / scale.value

const times = computed(() => {
  const data = props.data
  if (!data) return []
  const labels = data.end - data.start >= 86_400 ? shortDate : shortTime
  const middle = data.start + Math.round((data.end - data.start) / (2 * data.step)) * data.step
  return [data.start, middle, data.end].map((at) => labels(at))
})
const viewBox = computed(() => props.data ? [x(props.data.start), -3, props.data.end - props.data.start, 106].join(' ') : '')
const segments = computed(() => {
  const data = props.data
  if (!data) return []
  return data.series.flatMap(({ label, points }, series) => points.flatMap((point, index) => {
    const previous = points[index - 1]
    const next = points[index + 1]
    const key = label + ':' + point.at
    if (previous && point.at - previous.at <= data.step) return [{ key, series, from: previous, to: point }]
    return next && next.at - point.at <= data.step ? [] : [{ key, series, from: point, to: point }]
  }))
})
const rows = computed(() => {
  const byTime = new Map<number, Map<string, number>>()
  for (const { label, points } of props.data?.series ?? []) {
    for (const { at, value } of points) {
      const row = byTime.get(at) ?? new Map<string, number>()
      row.set(label, value)
      byTime.set(at, row)
    }
  }
  return [...byTime].sort(([a], [b]) => a - b)
})
const cursor = computed(() => {
  const data = props.data
  if (!data || active.value === undefined) return
  const values = rows.value.find(([at]) => at === active.value)?.[1]
  if (!values) return
  const at = active.value
  const time = data.end - data.start >= 3600 ? fullDate(at) : exactTime(at)
  const series = data.series.map(({ label }) => {
    const value = values.get(label)
    return { label, marker: value === undefined ? undefined : y(value), value: value === undefined ? t('unavailable') : formatted(chartValue(value, props.unit)) }
  })
  return { at, time, series, right: at <= (data.start + data.end) / 2 }
})

function pointer(event: globalThis.PointerEvent) {
  const rect = plot.value?.getBoundingClientRect()
  const data = props.data
  if (!rect?.width || !data || !rows.value.length) return
  const at = data.start + (data.end - data.start) * (event.clientX - rect.left) / rect.width
  keyboard.value = false
  active.value = rows.value.reduce((nearest, [time]) => Math.abs(time - at) < Math.abs(nearest - at) ? time : nearest, rows.value[0][0])
}

function startPointer(event: globalThis.PointerEvent) {
  if (event.pointerType === 'touch') plot.value?.setPointerCapture(event.pointerId)
  pointer(event)
}

function focus() {
  keyboard.value = true
  active.value ??= rows.value.at(-1)?.[0]
}

function clear() {
  active.value = undefined
  keyboard.value = false
}

function keydown(event: globalThis.KeyboardEvent) {
  const index = rows.value.findIndex(([at]) => at === active.value)
  let next: number
  switch (event.key) {
    case 'ArrowLeft': next = index < 0 ? rows.value.length - 1 : Math.max(0, index - 1); break
    case 'ArrowRight': next = Math.min(rows.value.length - 1, index + 1); break
    case 'Home': next = 0; break
    case 'End': next = rows.value.length - 1; break
    case 'Escape': clear(); return
    default: return
  }
  event.preventDefault()
  keyboard.value = true
  active.value = rows.value[next]?.[0]
}
</script>

<template>
  <figure v-if="data" class="dashboard-trend">
    <figcaption class="trend-legend">
      <span v-for="(line, index) in data.series" :key="line.label" :class="{ secondary: index === 1 }">
        {{ line.label }} · <strong>{{ line.latest === undefined ? t('unavailable') : formatted(chartValue(line.latest, unit)) }}</strong>
      </span>
    </figcaption>
    <div class="trend-frame">
      <div class="trend-axis" aria-hidden="true"><span v-for="tick in ticks" :key="tick">{{ tick }}</span></div>
      <div ref="plot" class="trend-plot" tabindex="0" role="group" :aria-label="t('titleHistoryUnit', { title, unit })" :aria-describedby="instructions"
        @pointermove="pointer" @pointerdown="startPointer" @pointerleave="$event.pointerType !== 'touch' && !keyboard && clear()"
        @pointercancel="clear" @focus="focus" @blur="clear" @keydown="keydown">
        <svg :viewBox="viewBox" preserveAspectRatio="none" aria-hidden="true">
          <g class="trend-grid">
            <line v-for="level in [0, 25, 50, 75, 100]" :key="level" :x1="x(data.start)" :x2="x(data.end)" :y1="level" :y2="level" vector-effect="non-scaling-stroke" />
          </g>
          <g class="trend-lines">
            <line v-for="{ key, series, from, to } in segments" :key="key" v-memo="[y(from.value), y(to.value), from.at, to.at]"
              :class="['trend-line', { secondary: series === 1 }]"
              :x1="x(from.at)" :x2="x(to.at)" :y1="y(from.value)" :y2="y(to.value)" vector-effect="non-scaling-stroke" />
          </g>
          <g v-if="cursor" class="trend-cursor">
            <line :x1="x(cursor.at)" :x2="x(cursor.at)" y1="0" y2="100" vector-effect="non-scaling-stroke" />
            <line v-if="cursor.series[0]?.marker !== undefined" :x1="x(data.start)" :x2="x(data.end)"
              :y1="cursor.series[0].marker" :y2="cursor.series[0].marker" vector-effect="non-scaling-stroke" />
            <template v-for="(line, index) in cursor.series" :key="line.label">
              <line v-if="line.marker !== undefined" :class="['trend-marker', { secondary: index === 1 }]"
                :x1="x(cursor.at)" :x2="x(cursor.at)" :y1="line.marker" :y2="line.marker" vector-effect="non-scaling-stroke" />
            </template>
          </g>
        </svg>
        <div v-if="cursor" :class="['trend-tooltip', { right: cursor.right }]" aria-hidden="true">
          <time :datetime="new Date(cursor.at * 1000).toISOString()">{{ cursor.time }}</time>
          <span v-for="line in cursor.series" :key="line.label">{{ line.label }} <strong>{{ line.value }}</strong></span>
        </div>
      </div>
      <div class="trend-times" aria-hidden="true"><span v-for="(time, index) in times" :key="index">{{ time }}</span></div>
    </div>
    <span :id="instructions" class="sr-only">{{ t('fromValueToValue2', { value: times[0], value2: times[2] }) }} {{ timeZone ?? t('localTime') }}{{ t('useLeftAndRightArrowKeysToReadEach') }}</span>
    <span class="sr-only" aria-live="polite">{{ keyboard && cursor ? [cursor.time, ...cursor.series.map((line) => line.label + ' ' + line.value)].join(', ') : '' }}</span>
  </figure>
  <p v-else class="trend-empty">{{ t('noSamplesYetForThisPeriod') }}</p>
</template>

<style scoped>
.dashboard-trend { display: flex; flex: 1; flex-direction: column; margin: 0; min-width: 0; }
.trend-legend { display: flex; flex-wrap: wrap; gap: 0 var(--space-4); margin-block: var(--space-1) var(--space-2); }
.trend-legend span::before { content: ''; display: inline-block; width: 1rem; margin-inline-end: var(--space-1); border-top: 2px solid var(--chart-primary); vertical-align: middle; }
.trend-legend span.secondary::before { border-color: var(--chart-secondary); }
.trend-legend strong { color: var(--text); }
.trend-frame { display: grid; flex: 1; grid-template-columns: auto minmax(0, 1fr); grid-template-rows: minmax(6rem, 1fr) auto; gap: var(--space-1) var(--space-2); }
.trend-axis { display: flex; flex-direction: column; justify-content: space-between; text-align: right; margin-block: -.35rem; }
.trend-axis, .trend-times { line-height: 1; }
.trend-legend, .trend-times, .trend-axis { font-size: var(--text-xs); color: var(--muted); font-variant-numeric: tabular-nums; }
.trend-times { grid-column: 2; display: grid; grid-template-columns: repeat(3, 1fr); margin-block-start: var(--space-1); }
.trend-times span:nth-child(2) { text-align: center; }
.trend-times span:last-child { text-align: right; }
.trend-plot { position: relative; min-width: 0; touch-action: pan-y; cursor: crosshair; }
.trend-plot:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
.trend-plot svg { width: 100%; height: 100%; display: block; overflow: visible; }
.trend-grid { stroke: var(--border); opacity: .75; }
.trend-line, .trend-marker { stroke: var(--chart-primary); stroke-width: 2; stroke-linecap: round; }
.trend-line.secondary, .trend-marker.secondary { stroke: var(--chart-secondary); }
.trend-cursor { stroke: var(--muted); stroke-dasharray: 3 3; }
.trend-cursor .trend-marker { stroke-width: 8; stroke-dasharray: none; }
.trend-tooltip { display: grid; position: absolute; inset: var(--space-2) auto auto var(--space-2); z-index: 1; gap: var(--space-1);
  max-inline-size: calc(100% - var(--space-4)); padding: var(--space-2); pointer-events: none; border: 1px solid var(--border);
  border-radius: var(--radius-surface); background: var(--surface-raised); box-shadow: var(--shadow-overlay); font-size: var(--text-xs); }
.trend-tooltip.right { inset-inline: auto var(--space-2); }
.trend-tooltip time { color: var(--muted); font-variant-numeric: tabular-nums; }
.trend-tooltip span { display: flex; flex-wrap: wrap; gap: 0 var(--space-2); justify-content: space-between; }
.trend-empty { min-height: 8rem; display: grid; align-content: center; color: var(--muted); margin: 0; }
</style>
