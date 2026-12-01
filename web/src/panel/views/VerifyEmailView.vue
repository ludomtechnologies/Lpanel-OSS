<script setup lang="ts">
import { computed, onScopeDispose, ref } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'

import { ApiError, checkResponse, usePanelApi } from '../../shared/api/panel'
import { useToasts } from '../../shared/toasts'
import { MAX_PASSWORD_LENGTH } from '../../shared/validation'

const route = useRoute()
const router = useRouter()
const { client } = usePanelApi()
const toasts = useToasts()
const token = computed(() => /^#token=([0-9a-f]{64})$/.exec(route.hash)?.[1])
const password = ref('')
const pending = ref(false)
const error = ref('')
const controller = new globalThis.AbortController()
onScopeDispose(() => controller.abort())

async function submit() {
  if (pending.value || !token.value) return
  if (!password.value || [...password.value].length > MAX_PASSWORD_LENGTH) {
    error.value = 'Enter a password of 1 to 1,024 characters.'
    return
  }
  pending.value = true
  error.value = ''
  try {
    checkResponse(await client.POST('/api/auth/verify-email', {
      body: { token: token.value, password: password.value },
      cache: 'no-store',
      signal: controller.signal,
    }))
    if (controller.signal.aborted) return
    password.value = ''
    await router.replace({ name: 'login' })
    toasts.show('Email verified. You can now sign in with your new password.')
  } catch (failure) {
    if (controller.signal.aborted) return
    error.value = failure instanceof ApiError && failure.status === 400
      ? 'This verification link is invalid or has expired.'
      : 'Could not verify your email. Please try again.'
  } finally {
    pending.value = false
  }
}
</script>

<template>
  <section class="card" aria-labelledby="verify-title">
    <h2 id="verify-title">Verify your email</h2>
    <form v-if="token" method="post" @submit.prevent="submit">
      <label class="field">Set your password
        <input v-model="password" type="password" autocomplete="new-password" :disabled="pending" required>
      </label>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button class="primary" type="submit" :disabled="pending">
        {{ pending ? 'Verifying…' : 'Verify email and set password' }}
      </button>
    </form>
    <p v-else>Open the link in your verification email to set your password.</p>
    <p><RouterLink :to="{ name: 'request-verification' }" replace>Request a new verification email</RouterLink></p>
    <p><RouterLink :to="{ name: 'login' }">Back to sign-in</RouterLink></p>
  </section>
</template>
