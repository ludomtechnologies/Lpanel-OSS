<script setup lang="ts">
import { t } from '../i18n'
import { Check, Clipboard, Terminal, X } from '@lucide/vue'
import { computed, nextTick, onMounted, onScopeDispose, ref, watch } from 'vue'

import AppDialog from './AppDialog.vue'
import { panelDate } from '../resource'
import { installTarget, lineTime, terminalLines, terminalTitle } from '../terminal-lines'
import { terminalPending, type TerminalEntry } from '../terminal-jobs'

const props = defineProps<{ entry: TerminalEntry; keep?: boolean }>()
const emit = defineEmits<{ close: []; dismiss: [] }>()
const log = ref<globalThis.HTMLElement>()
const following = ref(true)
const copyStatus = ref('')
const now = ref(Date.now())
const pending = computed(() => terminalPending(props.entry.snapshot) && !props.entry.unavailable)
const status = computed(() => props.entry.snapshot?.status)
const lines = computed(() => terminalLines(props.entry))
const packageOutput = computed(() => props.entry.snapshot?.job?.packageOutput)
const packageLines = computed(() => packageOutput.value?.lines ?? [])
const trimmed = computed(() => packageOutput.value?.trimmed ?? 0)
const target = computed(() => installTarget(props.entry.snapshot?.job))
const elapsed = computed(() => {
  const { snapshot, startedAt } = props.entry
  const start = panelDate(snapshot?.startedAt || startedAt).valueOf()
  const finish = panelDate(snapshot?.finishedAt || '').valueOf()
  const seconds = Number.isFinite(start) ? Math.max(0, Math.floor(((Number.isFinite(finish) ? finish : now.value) - start) / 1000)) : 0
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`
})
const stateLabel = computed(() => props.entry.unavailable ? t('unavailable') : ({
  queued: t('queued'), running: t('running'), ok: t('completed'), failed: t('failed'),
})[status.value ?? 'queued'])

watch(pending, (running, _, onCleanup) => {
  if (!running) return
  const timer = globalThis.setInterval(() => { now.value = Date.now() }, 1000)
  onCleanup(() => globalThis.clearInterval(timer))
}, { immediate: true })

let copyTimer: ReturnType<typeof globalThis.setTimeout> | undefined
onScopeDispose(() => globalThis.clearTimeout(copyTimer))

function scrollToEnd() {
  if (following.value && log.value) log.value.scrollTop = log.value.scrollHeight
}

onMounted(scrollToEnd)
watch([lines, packageLines], scrollToEnd, { flush: 'post' })

function scrolled() {
  const element = log.value
  if (element && element.scrollHeight - element.scrollTop - element.clientHeight > 12) following.value = false
}

function toggleScroll() {
  following.value = !following.value
  scrollToEnd()
}

async function copyLog() {
  const text = packageLines.value.length ? [
    ...(trimmed.value ? [`[${trimmed.value} older lines trimmed]`] : []),
    ...packageLines.value.map(line => line.text),
  ].join('\n') : lines.value.map(({ at, text, label }) => `[${lineTime(at)}] ${text}${label ? `  ${label}` : ''}`).join('\n')
  try {
    await globalThis.navigator.clipboard.writeText(text)
    copyStatus.value = t('logCopied')
  } catch {
    copyStatus.value = t('clipboardUnavailableSelectTheLogToCopy')
  }
  globalThis.clearTimeout(copyTimer)
  copyTimer = globalThis.setTimeout(() => { copyStatus.value = '' }, 3000)
}

const retryHref = computed(() => target.value && !target.value.is_copy
  ? { name: 'site-tab', params: { id: target.value.site_id, tab: 'apps' }, query: { install: props.entry.id } }
  : props.entry.href || undefined)

async function retryLocal() {
  emit('dismiss')
  await nextTick()
  props.entry.retryAction?.()
}
</script>

<template>
  <AppDialog class="terminal-job" :class="{ 'package-terminal': packageOutput }" :label="terminalTitle(entry)" @close="emit('close')">
    <div class="terminal-titlebar">
      <Terminal :size="19" aria-hidden="true" />
      <h2>{{ terminalTitle(entry) }}</h2>
      <button type="button" :aria-label="t('closeInstallationTerminal')" @click="emit('close')">
        <X :size="19" aria-hidden="true" />
      </button>
    </div>
    <div class="terminal-toolbar">
      <div class="terminal-state" :class="status" role="status">
        <span v-if="pending" class="terminal-spinner" aria-hidden="true" />
        <Check v-else-if="status === 'ok'" :size="16" aria-hidden="true" />
        <X v-else :size="16" aria-hidden="true" />
        <span>{{ stateLabel }}</span>
      </div>
      <span class="terminal-elapsed" :aria-label="t('elapsedTimeElapsed', { elapsed })">{{ elapsed }}</span>
      <button class="terminal-copy" type="button" @click="copyLog">
        <Clipboard :size="15" aria-hidden="true" /> {{ t('copyLog') }}
      </button>
    </div>

    <p v-if="trimmed" class="terminal-trimmed" role="status">{{ t('trimmedOlderLinesTrimmed', { trimmed }) }}</p>
    <div ref="log" class="terminal-log" role="log" :aria-label="t('installationLog')" aria-live="polite"
      aria-relevant="additions" tabindex="0" @scroll="scrolled">
      <ol v-if="packageLines.length" class="package-output">
        <li v-for="(line, index) in packageLines" :key="(trimmed + index)" :class="line.kind">{{ line.text }}</li>
      </ol>
      <ol v-else>
        <li v-for="(line, index) in lines" :key="`${line.at}:${line.text}:${index}`" :class="line.tone">
          <span class="line-time">[{{ lineTime(line.at) }}]</span>
          <span class="line-symbol" aria-hidden="true">{{ line.tone === 'ok' ? '✓' : line.tone === 'failed' ? '×' : line.tone === 'running' ? '›' : '·' }}</span>
          <span>{{ line.text }}<small v-if="line.label">{{ line.label }}</small><i v-if="line.tone === 'running' && pending" class="terminal-cursor" aria-hidden="true" /></span>
        </li>
      </ol>
    </div>
    <div class="terminal-log-controls">
      <button type="button" :aria-pressed="!following" @click="toggleScroll">{{ following ? t('pauseScrolling') : t('resumeScrolling') }}</button>
      <span v-if="copyStatus" role="status">{{ copyStatus }}</span>
      <span v-else-if="packageOutput">{{ t('lengthLines', { length: packageLines.length }) }}</span>
    </div>

    <div v-if="entry.error" class="terminal-notice" role="status">{{ entry.error }}</div>
    <div v-if="status === 'ok'" class="terminal-result terminal-success">
      <Check :size="21" aria-hidden="true" />
      <div><h3>{{ entry.localSite ? t('yourWebsiteIsReady') : t('completedSuccessfully') }}</h3>
        <a v-if="entry.localSite" :href="entry.localSite" target="_blank" rel="noopener noreferrer">{{ t('openWebsite') }}</a>
        <p v-else-if="entry.snapshot?.summary">{{ entry.snapshot.summary }}</p>
      </div>
    </div>
    <div v-else-if="status === 'failed'" class="terminal-result terminal-failure" role="status">
      <X :size="21" aria-hidden="true" />
      <div><h3>{{ entry.source === 'local' ? t('websiteCreationFailed') : t('theOperationCouldntFinish') }}</h3>
        <p>{{ entry.snapshot?.failure || (entry.href && entry.snapshot?.job?.error) || (target?.is_copy ? t('checkTheSourceAndDestinationWebsitesBefore') :
          entry.snapshot?.job?.kind === 'appinstall.run' ? t('checkTheInstallPathAndDatabaseCapacity') :
          t('reviewTheCurrentSettingsAndTryAgain')) }}</p>
      </div>
    </div>

    <slot :job="entry.snapshot?.job" />
    <div class="terminal-footer">
      <slot name="actions" />
      <button v-if="status === 'failed' && entry.retryAction" type="button" @click="retryLocal">{{ t('tryAgain') }}</button>
      <RouterLink v-else-if="status === 'failed' && retryHref && !keep" class="button-link"
        :to="retryHref" @click="emit('dismiss')">{{ t('tryAgain') }}</RouterLink>
      <button v-if="pending || keep" type="button" @click="emit('close')">{{ t('hideTerminal') }}</button>
      <button v-else type="button" @click="emit('dismiss')">{{ t('dismiss') }}</button>
    </div>
  </AppDialog>
</template>

<style scoped>
.terminal-job {
  color-scheme: dark;
  width: min(46rem, calc(100% - 1.5rem));
  max-height: calc(100dvh - 1.5rem);
  color: #edf3fc;
  background: #111925;
  border-color: #3b4a5f;
  overflow: auto;
  font: 0.875rem/1.55 ui-monospace, 'Cascadia Code', Consolas, monospace;
  --text: #edf3fc;
  --muted: #acbad0;
  --control-border: var(--control-border-dark);
  --focus: var(--focus-dark);
  --border: #40516a;
  --surface: #192536;
  --surface-raised: #111925;
}
.terminal-job.package-terminal {
  inset: 0;
  margin: auto;
  width: min(56rem, calc(100% - 1.5rem));
}
.package-terminal .terminal-log {
  background: #300a24;
  color: #f7edf4;
  border-color: #664052;
  min-height: min(16rem, 43dvh);
  max-height: min(26rem, 48dvh);
}
.package-output li {
  display: block;
  padding-block: 0;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.package-output .phase {
  color: #f4c789;
  font-weight: 700;
  margin-block: .6em .2em;
}
.package-output .phase:first-child { margin-block-start: 0; }
.package-output .command { color: #b9efa4; }
.package-terminal .terminal-trimmed { margin: 0 1.15rem .35rem; color: #f4c789; }
.terminal-job::backdrop { background: #070b15b8; }
.terminal-job :deep(.dialog-body) { padding: 0; }
.terminal-job :is(h2, h3, p) { margin: 0; color: inherit; }
.terminal-job :is(button, .button-link) {
  min-height: 2.25rem;
  padding: .3rem .65rem;
  color: #edf3fc;
  border-color: var(--control-border);
  background: #1e2b3d;
  font: inherit;
}
.terminal-job :is(button, .button-link):hover { background: #2b3b52; }
.terminal-job :deep(a:not(.button-link)) { color: #a1d4ff; text-decoration: underline; }
.terminal-titlebar, .terminal-toolbar, .terminal-footer, .terminal-log-controls {
  display: flex;
  align-items: center;
  gap: .65rem;
  padding: .7rem 1.15rem;
}
.terminal-titlebar { background: #192536; border-bottom: 1px solid #33435a; }
.terminal-titlebar > svg { color: #8bdcc8; flex-shrink: 0; }
.terminal-titlebar h2 { flex: 1; font-size: 1rem; font-weight: 650; letter-spacing: -.025em; }
.terminal-titlebar button { padding: 0 .45rem; background: transparent; border-color: transparent; display: grid; place-items: center; }
.terminal-toolbar { padding-block: .65rem; }
.terminal-state, .terminal-copy { display: inline-flex; gap: .45rem; align-items: center; }
.terminal-state { color: #b5d4ff; }
.terminal-state.ok { color: #8ae6bb; }
.terminal-state.failed { color: #ffacb0; }
.terminal-copy { margin-inline-start: auto; }
.terminal-elapsed, .line-time { color: #a0b1ca; font-variant-numeric: tabular-nums; }
.terminal-spinner { width: .9rem; height: .9rem; border: 2px solid #465f82; border-top-color: #b5d4ff; border-radius: var(--radius-circle); animation: terminal-spin .85s linear infinite; }
.terminal-log {
  min-height: min(13rem, 29dvh);
  max-height: min(20rem, 34dvh);
  margin: 0 1.15rem;
  padding: .8rem .85rem;
  overflow: auto;
  overscroll-behavior: contain;
  border-radius: var(--radius-surface);
  border: 1px solid #2d3c52;
  background: #0b121c;
}
.terminal-log ol { margin: 0; padding: 0; }
.terminal-log li { display: grid; grid-template-columns: auto 1ch minmax(0, 1fr); gap: .65em; padding-block: .23em; }
.terminal-log .ok .line-symbol, .terminal-log small { color: #8ae6bb; }
.terminal-log .failed, .terminal-log .failed small { color: #ffacb0; }
.terminal-log .running .line-symbol { color: #b5d4ff; }
.terminal-log .muted { color: #adbbcf; }
.terminal-log small { margin-inline-start: .8em; font: inherit; }
.terminal-cursor { display: inline-block; width: .58em; height: .96em; margin-inline-start: .6em; vertical-align: -.12em; background: #91dfcf; animation: terminal-blink 1.1s steps(2, start) infinite; }
.terminal-log-controls { min-height: 2.7rem; justify-content: space-between; color: #bac8dc; padding-block: .25rem; }
.terminal-log-controls button { background: transparent; border-color: transparent; padding-inline: .25rem; }
.terminal-result, .terminal-notice { margin: 0 1.15rem .75rem; padding: .75rem .9rem; border-radius: var(--radius-surface); }
.terminal-result { display: flex; align-items: flex-start; gap: .65rem; border: 1px solid; }
.terminal-result > svg { flex-shrink: 0; margin-top: .12rem; }
.terminal-result h3 { font-size: .95rem; }
.terminal-result p { margin-top: .25rem; }
.terminal-success { color: #adf0cd; background: #132c28; border-color: #30614f; }
.terminal-failure { color: #ffc0c3; background: #331e28; border-color: #72414e; }
.terminal-notice { color: #ffe3a6; background: #332b20; }
.terminal-footer { justify-content: flex-end; flex-wrap: wrap; border-top: 1px solid #2d3c52; }
@keyframes terminal-spin { to { transform: rotate(360deg); } }
@keyframes terminal-blink { to { visibility: hidden; } }
@media (max-width: 480px) {
  .terminal-titlebar, .terminal-toolbar, .terminal-footer, .terminal-log-controls { padding-inline: .7rem; }
  .terminal-log, .terminal-result, .terminal-notice { margin-inline: .7rem; }
  .terminal-log { padding-inline: .55rem; font-size: .78rem; }
}
@media (prefers-reduced-motion: reduce) {
  .terminal-spinner, .terminal-cursor { animation: none; }
}
</style>
