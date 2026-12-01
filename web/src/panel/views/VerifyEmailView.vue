<script setup lang="ts">
import { computed, onScopeDispose, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { ApiError, checkResponse, usePanelApi } from '../../shared/api/panel'
import { MAX_PASSWORD_LENGTH } from '../../shared/validation'

const route = useRoute()
const router = useRouter()
const api = usePanelApi()
const token = computed(() => /^#token=([a-f0-9]{64})$/.exec(route.hash)?.[1])
const orderOnly = computed(() => route.name === 'confirm-order')
const confirmed = ref(false)
const password = ref('')
const pending = ref(false)
const error = ref('')
const controller = new globalThis.AbortController()
onScopeDispose(() => controller.abort())

async function verify() {
  if (pending.value || !token.value) return
  if (!orderOnly.value && (!password.value || [...password.value].length > MAX_PASSWORD_LENGTH)) {
    error.value = 'Enter a password of up to 1,024 characters.'
    return
  }
  pending.value = true
  error.value = ''
  try {
    if (orderOnly.value) {
      checkResponse(await api.client.POST('/api/auth/confirm-order', {
        body: { token: token.value },
        signal: controller.signal,
      }))
      if (controller.signal.aborted) return
      confirmed.value = true
      await router.replace({ name: 'confirm-order' })
    } else {
      checkResponse(await api.client.POST('/api/auth/verify-email', {
        body: { token: token.value, password: password.value },
        signal: controller.signal,
      }))
      if (controller.signal.aborted) return
      password.value = ''
      await router.replace({ name: 'login' })
    }
  } catch (failure) {
    if (controller.signal.aborted) return
    error.value = failure instanceof ApiError && failure.status === 400
      ? 'This verification link has expired or already been used. Submit the signup form to request a new link.'
      : orderOnly.value ? 'Could not confirm your order. Please try again.' : 'Could not verify your email. Please try again.'
  } finally {
    pending.value = false
  }
}
</script>

<template>
  <section class="card" aria-labelledby="verify-email-title">
    <h2 id="verify-email-title">{{ orderOnly ? 'Confirm your hosting order' : 'Verify your email' }}</h2>
    <p v-if="orderOnly && confirmed" role="status">Your order was confirmed and is awaiting review.</p>
    <form v-else-if="token" method="post" @submit.prevent="verify">
      <p v-if="orderOnly">Confirm the domain and plan shown in your email.</p>
      <label v-else class="field">Choose your password
        <input v-model="password" type="password" autocomplete="new-password" :disabled="pending" required>
      </label>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button class="primary" type="submit" :disabled="pending">
        {{ pending ? 'Submitting…' : orderOnly ? 'Confirm order' : 'Verify email and set password' }}
      </button>
    </form>
    <p v-else role="alert">Open the verification link from your email to continue.</p>
  </section>
</template>
