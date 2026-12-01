<script setup lang="ts">
import { computed, onScopeDispose, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { ApiError, checkResponse, usePanelApi } from '../../shared/api/panel'
import { MAX_PASSWORD_LENGTH } from '../../shared/validation'

const route = useRoute()
const router = useRouter()
const api = usePanelApi()
const link = computed(() => /^#token=([a-f0-9]{64})(&order=1)?$/.exec(route.hash))
const token = computed(() => link.value?.[1])
const orderOnly = computed(() => !!link.value?.[2])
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
    checkResponse(await api.client.POST('/api/auth/verify-email', {
      body: { token: token.value, ...(orderOnly.value ? {} : { password: password.value }) },
      signal: controller.signal,
    }))
    if (controller.signal.aborted) return
    password.value = ''
    await router.replace({ name: 'login' })
  } catch (failure) {
    if (controller.signal.aborted) return
    error.value = failure instanceof ApiError && failure.status === 400
      ? 'This verification link has expired or already been used. Submit the signup form to request a new link.'
      : 'Could not verify your email. Please try again.'
  } finally {
    pending.value = false
  }
}
</script>

<template>
  <section class="card" aria-labelledby="verify-email-title">
    <h2 id="verify-email-title">{{ orderOnly ? 'Confirm your signup' : 'Verify your email' }}</h2>
    <form v-if="token" method="post" @submit.prevent="verify">
      <label v-if="!orderOnly" class="field">Choose your password
        <input v-model="password" type="password" autocomplete="new-password" :disabled="pending" required>
      </label>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button class="primary" type="submit" :disabled="pending">
        {{ pending ? 'Confirming…' : orderOnly ? 'Confirm signup details' : 'Verify email and set password' }}
      </button>
    </form>
    <p v-else role="alert">Open the verification link from your email to continue.</p>
  </section>
</template>
