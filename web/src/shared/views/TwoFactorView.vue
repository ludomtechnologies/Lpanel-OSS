<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { checkResponse, responseData, usePanelApi } from '../api/panel'
import type { components } from '../api/schema'
import Button from '../components/AppButton.vue'
import PageHeader from '../components/PageHeader.vue'
import Card from '../components/PanelCard.vue'
import ResourceState from '../components/PanelResourceState.vue'
import { formatDate, panelDate, useAction, useResource } from '../resource'
import { loginDestination } from '../router'
import { useSessionStore } from '../session'
import TwoFactorPolicy from './TwoFactorPolicy.vue'

const props = defineProps<{ forced?: boolean }>()
const api = usePanelApi()
const route = useRoute()
const router = useRouter()
const session = useSessionStore()
const { data, pending, error, refresh } = useResource(api.twoFactorStatus, 'Could not load two-factor settings.')
const { busy, run } = useAction()

const action = ref<'setup' | 'disable'>()
const setup = ref<components['schemas']['SetupView']>()
const password = ref('')
const code = ref('')
const currentCode = ref('')
const recoveryCodes = ref<string[]>([])
const qrPath = computed(() => setup.value?.qr.map(
  (row, y) => row.map((dark, x) => dark ? `M${x} ${y}h1v1h-1z` : '').join(''),
).join('') ?? '')
const required = computed(() => data.value?.deadline != null && panelDate(data.value.deadline).getTime() <= Date.now())

function cancelAction() {
  action.value = undefined
  setup.value = undefined
  password.value = ''
  code.value = ''
  currentCode.value = ''
}

function startSetup() {
  void run(async (signal) => {
    try {
      setup.value = responseData(await api.client.POST('/api/auth/two-factor/setup', {
        body: { password: password.value }, signal,
      }))
    } finally {
      password.value = ''
    }
  }, 'Could not start authenticator setup.')
}

function confirmSetup() {
  void run(async (signal) => {
    try {
      const result = responseData(await api.client.POST('/api/auth/two-factor/confirm', {
        body: { code: code.value.trim(), current_code: data.value?.enabled ? currentCode.value.trim() : undefined },
        signal,
      }))
      if (signal.aborted) return
      recoveryCodes.value = result.recovery_codes
      cancelAction()
      if (!props.forced) {
        await refresh()
        await session.restore(api, signal)
      }
    } finally {
      code.value = ''
      currentCode.value = ''
    }
  }, 'Could not confirm authenticator setup.')
}

function disable() {
  void run(async (signal) => {
    try {
      checkResponse(await api.client.POST('/api/auth/two-factor/disable', {
        body: { password: password.value, code: currentCode.value.trim() }, signal,
      }))
      if (signal.aborted) return
      cancelAction()
      await refresh()
      await session.restore(api, signal)
    } finally {
      password.value = ''
      currentCode.value = ''
    }
  }, 'Could not disable two-factor sign-in.')
}

function backToSignIn() {
  void run(async () => {
    await session.signOut(api)
    await router.replace({ name: 'login', query: { next: route.query.next } })
  }, 'Could not cancel sign-in.')
}

async function finish() {
  if (props.forced) await router.replace(loginDestination(router, route.query.next))
  recoveryCodes.value = []
}
</script>

<template>
  <section class="two-factor">
    <PageHeader :title="forced ? 'Set up two-factor sign-in' : 'Two-factor sign-in'"
      :description="forced ? 'Your panel requires an authenticator app before you can continue.' : undefined" />
    <Card v-if="recoveryCodes.length" aria-labelledby="recovery-title">
      <h3 id="recovery-title">Save your recovery codes</h3>
      <p>Store these codes somewhere safe. You can use each code once if you lose access to your authenticator.</p>
      <ul class="recovery-codes">
        <li v-for="value in recoveryCodes" :key="value"><code>{{ value }}</code></li>
      </ul>
      <Button variant="primary" type="button" @click="finish">{{ forced ? 'Continue to panel' : 'Done' }}</Button>
    </Card>
    <ResourceState v-else :pending="pending" :error="error" @retry="refresh">
      <Card v-if="data" aria-labelledby="authenticator-title">
        <h3 id="authenticator-title">Authenticator app</h3>
        <p v-if="!forced">{{ data.enabled ? 'Two-factor sign-in is enabled.' : 'Two-factor sign-in is disabled.' }}</p>
        <p v-if="!forced && !data.enabled && data.deadline">Enroll by {{ formatDate(data.deadline) }} to retain access to the panel.</p>
        <form v-if="setup" method="post" @submit.prevent="confirmSetup">
          <p>Scan the QR code in your authenticator app or enter the setup key manually.</p>
          <svg class="setup-qr" role="img" aria-label="Authenticator setup QR code"
            :viewBox="`0 0 ${setup.qr.length} ${setup.qr.length}`" shape-rendering="crispEdges">
            <rect width="100%" height="100%" fill="white" />
            <path :d="qrPath" fill="black" />
          </svg>
          <p>Setup key <code>{{ setup.secret }}</code></p>
          <label v-if="data.enabled" class="field">Current authenticator code
            <input v-model="currentCode" inputmode="numeric" autocomplete="off" pattern="[0-9]{6}" maxlength="6" required>
          </label>
          <label class="field">{{ data.enabled ? 'New authenticator code' : 'Authenticator code' }}
            <input v-model="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required>
          </label>
          <div class="actions">
            <Button variant="primary" type="submit" :loading="busy">Confirm authenticator</Button>
            <Button type="button" :disabled="busy" @click="cancelAction">Start over</Button>
          </div>
        </form>
        <form v-else-if="action || forced" method="post" @submit.prevent="action === 'disable' ? disable() : startSetup()">
          <label class="field">Your password
            <input v-model="password" type="password" autocomplete="current-password" maxlength="1024" required>
          </label>
          <label v-if="action === 'disable'" class="field">Current authenticator code
            <input v-model="currentCode" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required>
          </label>
          <div class="actions">
            <Button :variant="action === 'disable' ? 'danger' : 'primary'" type="submit" :loading="busy">
              {{ action === 'disable' ? 'Disable two-factor sign-in' : 'Show setup code' }}
            </Button>
            <Button v-if="!forced" type="button" :disabled="busy" @click="cancelAction">Cancel</Button>
          </div>
        </form>
        <div v-else class="actions">
          <Button variant="primary" type="button" @click="action = 'setup'">{{ data.enabled ? 'Replace authenticator' : 'Set up authenticator' }}</Button>
          <Button v-if="data.enabled && !required" type="button" @click="action = 'disable'">Disable two-factor sign-in</Button>
        </div>
      </Card>
    </ResourceState>
    <Button v-if="forced && !recoveryCodes.length" type="button" :disabled="busy" @click="backToSignIn">Back to sign-in</Button>
    <TwoFactorPolicy v-if="!forced && api.role === 'admin' && !recoveryCodes.length" />
  </section>
</template>

<style scoped>
.two-factor { display: grid; gap: var(--space-4, 1rem); }
.setup-qr { display: block; width: 12rem; max-width: 100%; height: auto; }
.recovery-codes { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 18rem), 1fr)); gap: .25rem 1rem; padding-inline-start: 1.25rem; }
code { overflow-wrap: anywhere; }
</style>
