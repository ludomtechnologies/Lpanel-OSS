<script setup lang="ts">
import { t } from '../../shared/i18n'
/* global AbortController, HTMLElement, MessageEvent, ResizeObserver, TextEncoder, WebSocket, window */
import { FitAddon } from '@xterm/addon-fit'
import { Terminal } from '@xterm/xterm'
import { computed, onBeforeUnmount, ref, watch } from 'vue'

import { responseData, usePanelApi } from '../../shared/api/panel'
import EmptyState from '../../shared/components/EmptyState.vue'
import PhpCliPicker from '../../shared/components/PhpCliPicker.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useResource } from '../../shared/resource'
import { useClientApi } from '../api'
import { sendTerminalInput, terminalProtocol, terminalSize, terminalUrl } from '../terminal'
import '@xterm/xterm/css/xterm.css'

const api = useClientApi()
const { client } = usePanelApi()
const { data, pending, error, refresh } = useResource(api.sshAccounts, t('couldNotLoadHostingAccounts'))
const accountId = ref('')
const account = computed(() => data.value?.accounts.find((candidate) => candidate.id === accountId.value))
const container = ref<HTMLElement>()
const active = ref(false)
const status = ref('')
const encoder = new TextEncoder()
let connection: WebSocket | undefined
let request: AbortController | undefined
let emulator: Terminal | undefined
let observer: ResizeObserver | undefined

watch(data, (inventory) => {
  if (!inventory?.accounts.some(({ id }) => id === accountId.value)) {
    accountId.value = inventory?.accounts.find(({ enabled, available }) => enabled && available)?.id
      ?? inventory?.accounts[0]?.id ?? ''
  }
})

watch(accountId, () => {
  if (active.value) disconnect()
  observer?.disconnect()
  emulator?.dispose()
  observer = undefined
  emulator = undefined
  status.value = ''
})

function disconnect() {
  request?.abort()
  request = undefined
  const socket = connection
  connection = undefined
  socket?.close()
  emulator?.blur()
  active.value = false
  status.value = t('disconnected')
}

async function connect() {
  const selected = account.value
  if (!selected?.enabled || !selected.available || active.value || !container.value) return

  const controller = new AbortController()
  request = controller
  active.value = true
  status.value = t('connecting')
  observer?.disconnect()
  emulator?.dispose()
  try {
    const url = terminalUrl(window.location.origin, selected.id)
    const { csrf_token } = responseData(await client.GET('/api/auth/csrf', { signal: controller.signal }))
    if (controller.signal.aborted || !container.value) return
    const terminal = new Terminal({ cursorBlink: true, scrollback: 1000, screenReaderMode: true })
    emulator = terminal
    const fit = new FitAddon()
    terminal.loadAddon(fit)
    terminal.open(container.value)
    terminal.parser.registerOscHandler(8, () => true)
    observer = new ResizeObserver(() => fit.fit())
    observer.observe(container.value)

    const socket = new WebSocket(url, [terminalProtocol, `csrf.${csrf_token}`])
    connection = socket
    socket.binaryType = 'arraybuffer'
    terminal.onData((input) => sendTerminalInput(socket, encoder.encode(input)))
    terminal.onBinary((input) => sendTerminalInput(socket, Uint8Array.from(input, (char) => char.charCodeAt(0))))
    terminal.onResize(({ cols, rows }) => {
      if (socket.readyState === WebSocket.OPEN) socket.send(terminalSize(cols, rows))
    })
    socket.onopen = () => {
      if (connection !== socket) return
      status.value = t('connected')
      fit.fit()
      socket.send(terminalSize(terminal.cols, terminal.rows))
      terminal.focus()
    }
    socket.onmessage = ({ data: bytes }: MessageEvent<ArrayBuffer>) => {
      if (connection !== socket) return
      terminal.write(new Uint8Array(bytes), () => {
        if (socket.readyState === WebSocket.OPEN) socket.send(new Uint8Array([2]))
      })
    }
    socket.onclose = (event) => {
      if (connection !== socket) return
      connection = undefined
      active.value = false
      terminal.blur()
      status.value = event.reason || t('couldNotKeepTheTerminalConnected')
    }
  } catch {
    if (controller.signal.aborted) return
    observer?.disconnect()
    emulator?.dispose()
    observer = undefined
    emulator = undefined
    active.value = false
    status.value = t('couldNotConnectToTheWebTerminal')
  } finally {
    if (request === controller) request = undefined
  }
}

onBeforeUnmount(() => {
  disconnect()
  observer?.disconnect()
  emulator?.dispose()
})
</script>

<template>
  <section>
    <PageHeader :title="t('webTerminal')" :description="t('openAJailedShellForYourHosting')" />
    <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
      <EmptyState v-if="!data?.accounts.length" :title="t('youHaveNoHostingAccounts')" />
      <div v-else class="surface terminal-panel">
        <div class="terminal-controls">
          <label class="field">{{ t('hostingAccount') }}
            <select v-model="accountId" :disabled="active">
              <option v-for="entry in data.accounts" :key="entry.id" :value="entry.id">{{ entry.username }}</option>
            </select>
          </label>
          <button v-if="active" type="button" @click="disconnect">{{ t('disconnect') }}</button>
          <button v-else class="primary" type="button" :disabled="!account?.enabled || !account.available" @click="connect">{{ t('connect') }}</button>
        </div>
        <PhpCliPicker v-if="account?.available" :key="account.id"
          :load="signal => api.cliPhp(accountId, signal)"
          :save="(version, signal) => api.setCliPhp(accountId, version, signal)" />
        <p v-if="account && !account.available">{{ t('theTerminalIsUnavailableForThisAccount') }}</p>
        <p v-else-if="account && !account.enabled">{{ t('yourHostingPlanDoesNotIncludeTerminal') }}</p>
        <p v-else>{{ t('oneTerminalPerAccountUpToTwo') }}</p>
        <p v-if="status" role="status">{{ status }}</p>
        <div ref="container" class="terminal-screen" :aria-label="t('hostingAccountTerminal')" />
      </div>
    </ResourceState>
  </section>
</template>

<style scoped>
.terminal-panel { display: grid; gap: 1rem; min-width: 0; padding: 1rem; }
.terminal-controls { display: flex; flex-wrap: wrap; gap: .75rem; align-items: end; }
.terminal-controls .field { flex: 1 1 12rem; max-width: 24rem; }
.terminal-panel p { margin: 0; }
.terminal-screen { height: min(60vh, 36rem); min-height: 14rem; min-width: 0; overflow: hidden; border-radius: var(--radius-surface); padding: .75rem; background: #000; }
</style>
