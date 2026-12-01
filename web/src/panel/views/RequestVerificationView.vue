<script setup lang="ts">
import { onScopeDispose, ref } from 'vue'
import { RouterLink } from 'vue-router'

import { ApiError, checkResponse, usePanelApi } from '../../shared/api/panel'

const { client } = usePanelApi()
const email = ref('')
const pending = ref(false)
const requested = ref(false)
const error = ref('')
const controller = new globalThis.AbortController()
onScopeDispose(() => controller.abort())

async function submit() {
  if (pending.value || !email.value) return
  pending.value = true
  requested.value = false
  error.value = ''
  try {
    checkResponse(await client.POST('/api/auth/request-verification', {
      body: { email: email.value },
      cache: 'no-store',
      signal: controller.signal,
    }))
    if (controller.signal.aborted) return
    email.value = ''
    requested.value = true
  } catch (failure) {
    if (controller.signal.aborted) return
    error.value = failure instanceof ApiError && failure.status === 429
      ? 'Too many requests. Try again later.'
      : 'Could not request a verification email. Please try again.'
  } finally {
    pending.value = false
  }
}
</script>

<template>
  <section class="card" aria-labelledby="request-verification-title">
    <h2 id="request-verification-title">Request a new verification email</h2>
    <form method="post" @submit.prevent="submit">
      <label class="field">Email address used to sign up
        <input v-model.trim="email" type="email" autocomplete="email" maxlength="254" :disabled="pending" required>
      </label>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button class="primary" type="submit" :disabled="pending">
        {{ pending ? 'Requesting…' : 'Send verification email' }}
      </button>
    </form>
    <p v-if="requested" role="status">If this address is awaiting verification, you’ll receive a new link.</p>
    <p><RouterLink :to="{ name: 'login' }">Back to sign-in</RouterLink></p>
  </section>
</template>
