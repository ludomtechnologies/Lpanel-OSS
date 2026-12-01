<script setup lang="ts">
import { onScopeDispose, ref } from 'vue'
import { useRouter } from 'vue-router'

import { ApiError } from '../shared/api/panel'
import { MAX_PASSWORD_LENGTH } from '../shared/validation'
import { useLandingApi } from './api'

const { slug, csrfToken } = defineProps<{ slug: string; csrfToken: string }>()
const api = useLandingApi()
const router = useRouter()
const name = ref('')
const email = ref('')
const password = ref('')
const primaryDomain = ref('')
const honeypot = ref('')
const pending = ref(false)
const error = ref('')
const controller = new globalThis.AbortController()
onScopeDispose(() => controller.abort())

function signupError(failure: unknown) {
  if (failure instanceof ApiError) {
    switch (failure.status) {
      case 403: return 'Could not verify the signup request. Reload the page and try again.'
      case 404: return 'This plan is no longer available.'
      case 422: return 'Check your signup details and try again.'
      case 429: return 'Too many signup attempts. Try again later.'
    }
  }
  return 'Could not submit your signup. Please try again.'
}

async function submit() {
  if (pending.value) return
  error.value = ''
  if (!name.value || !email.value || !password.value || !primaryDomain.value) {
    error.value = 'Fill in all required fields.'
    return
  }
  if ([...password.value].length > MAX_PASSWORD_LENGTH) {
    error.value = 'Use 1,024 characters or fewer for your password.'
    return
  }
  pending.value = true
  try {
    await api.signup({
      name: name.value,
      email: email.value,
      password: password.value,
      primary_domain: primaryDomain.value,
      plan_slug: slug,
      honeypot: honeypot.value,
    }, csrfToken, controller.signal)
    if (controller.signal.aborted) return
    password.value = ''
    await router.replace({ name: 'check-email' })
  } catch (failure) {
    if (!controller.signal.aborted) error.value = signupError(failure)
  } finally {
    pending.value = false
  }
}
</script>

<template>
  <form class="landing-card" method="post" @submit.prevent="submit">
    <h2>Your details</h2>
    <fieldset :disabled="pending" class="landing-fields">
      <label class="field">Full name
        <input v-model.trim="name" autocomplete="name" required>
      </label>
      <label class="field">Email address
        <input v-model.trim="email" type="email" autocomplete="email" maxlength="254" required>
      </label>
      <label class="field">Password
        <input v-model="password" type="password" autocomplete="new-password" required>
      </label>
      <label class="field">Primary domain
        <input
          v-model.trim="primaryDomain"
          inputmode="url"
          autocomplete="off"
          autocapitalize="none"
          :spellcheck="false"
          placeholder="example.com"
          required
        >
      </label>
      <label hidden>Leave this field blank
        <input v-model="honeypot" autocomplete="off" tabindex="-1">
      </label>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button class="primary" type="submit" :disabled="pending">
        {{ pending ? 'Submitting…' : 'Sign up' }}
      </button>
    </fieldset>
  </form>
</template>
