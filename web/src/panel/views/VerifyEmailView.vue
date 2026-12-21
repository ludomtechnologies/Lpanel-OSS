<script setup lang="ts">
import Card from '../../shared/components/PanelCard.vue'
import { computed, ref, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'

import { ApiError, checkResponse, responseData, usePanelApi } from '../../shared/api/panel'
import type { components } from '../../shared/api/schema'
import { useToasts } from '../../shared/toasts'
import { validateNewPassword } from '../../shared/validation'

const route = useRoute()
const router = useRouter()
const api = usePanelApi()
const toasts = useToasts()
const link = computed(() => /^#(token|signup)=([a-f0-9]{64})$/.exec(route.hash))
const token = computed(() => link.value?.[2])
const signup = computed(() => link.value?.[1] === 'signup')
const orderOnly = computed(() => route.name === 'confirm-order')
const confirmed = ref(false)
const password = ref('')
const pending = ref(false)
const error = ref('')
const review = ref<components['schemas']['SignupReview']>()
const reviewing = ref(false)
let controller: globalThis.AbortController

watch([token, signup, orderOnly], async ([value, isSignup, confirmOnly], previous, onCleanup) => {
  const request = new globalThis.AbortController()
  controller = request
  onCleanup(() => request.abort())
  review.value = undefined
  error.value = ''
  password.value = ''
  pending.value = false
  reviewing.value = Boolean(value && isSignup)
  if (value || confirmOnly !== previous?.[2]) confirmed.value = false
  if (!value) return
  if (!isSignup) {
    if (confirmOnly) error.value = 'This signup link has expired. Sign up again.'
    return
  }
  try {
    const details = responseData(await api.client.POST('/api/auth/signup-details', {
      body: { token: value },
      cache: 'no-store',
      signal: request.signal,
    }))
    if (request.signal.aborted) return
    if (details.confirm_only !== confirmOnly) {
      error.value = 'This signup link is invalid. Sign up again.'
      return
    }
    review.value = details
  } catch (failure) {
    if (request.signal.aborted) return
    error.value = failure instanceof ApiError && failure.status === 400
      ? 'This signup link has expired or already been used. Sign up again.'
      : 'Could not load the signup details. Reload the page to try again.'
  } finally {
    if (!request.signal.aborted) reviewing.value = false
  }
}, { immediate: true })

async function verify() {
  const value = token.value
  if (pending.value || !value || ((signup.value || orderOnly.value) && !review.value)) return
  if (!orderOnly.value) {
    error.value = validateNewPassword(password.value)
    if (error.value) return
  }
  pending.value = true
  error.value = ''
  const { signal } = controller
  try {
    if (orderOnly.value) {
      checkResponse(await api.client.POST('/api/auth/confirm-order', {
        body: { token: value },
        cache: 'no-store',
        signal,
      }))
      if (signal.aborted) return
      confirmed.value = true
      await router.replace({ name: 'confirm-order' })
    } else {
      checkResponse(await api.client.POST('/api/auth/verify-email', {
        body: { token: value, password: password.value, ...(signup.value ? { signup: true } : {}) },
        cache: 'no-store',
        signal,
      }))
      if (signal.aborted) return
      password.value = ''
      await router.replace({ name: 'login' })
      toasts.show('Email verified. You can now sign in with your new password.')
    }
  } catch (failure) {
    if (signal.aborted) return
    if (failure instanceof ApiError && failure.status === 409) {
      review.value = undefined
      error.value = 'This plan is unavailable or its terms changed. Sign up again.'
    } else if (failure instanceof ApiError && failure.status === 400) {
      error.value = signup.value || orderOnly.value
        ? 'This signup link has expired or already been used. Sign up again for a new link.'
        : 'This verification link has expired or already been used.'
    } else if (failure instanceof ApiError && failure.status === 402) {
      error.value = 'Signup confirmation is currently unavailable. Try again later.'
    } else if (failure instanceof ApiError && failure.status === 429) {
      error.value = 'Too many confirmation attempts. Try again later.'
    } else {
      error.value = orderOnly.value ? 'Could not confirm your order. Please try again.' : 'Could not verify your email. Please try again.'
    }
  } finally {
    if (!signal.aborted) pending.value = false
  }
}
</script>

<template>
  <Card aria-labelledby="verify-email-title">
    <h2 id="verify-email-title">{{ orderOnly ? 'Confirm your hosting order' : 'Verify your email' }}</h2>
    <p v-if="orderOnly && confirmed" role="status">Your order was confirmed. Check <a href="/billing">Billing</a> for any invoice to pay.</p>
    <p v-else-if="reviewing" role="status">Loading signup details…</p>
    <form v-else-if="token && (review || (!signup && !orderOnly))" method="post" @submit.prevent="verify">
      <dl v-if="review">
        <dt>Primary domain</dt><dd>{{ review.primary_domain }}</dd>
        <dt>Plan</dt><dd>{{ review.name }} ({{ review.slug }})</dd>
        <dt>Price</dt><dd>{{ review.currency }} {{ (review.price_cents / 100).toFixed(2) }} / {{ review.period === 'monthly' ? 'month' : 'year' }}</dd>
        <dt>Sites</dt><dd>{{ review.max_sites }}</dd>
        <dt>Databases</dt><dd>{{ review.max_databases }}</dd>
        <dt>Storage</dt><dd>{{ review.disk_mb }} MB</dd>
        <dt>Bandwidth</dt><dd>{{ review.bandwidth_gb }} GB</dd>
        <dt>Inode limit</dt><dd>{{ review.inode_limit ?? 'Unlimited' }}</dd>
        <dt>Dedicated IPs</dt><dd>{{ review.dedicated_ips ?? 0 }}</dd>
      </dl>
      <label v-if="!orderOnly" class="field">Choose your password
        <input v-model="password" type="password" autocomplete="new-password" :disabled="pending" required>
      </label>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button class="primary" type="submit" :disabled="pending">
        {{ pending ? 'Submitting…' : orderOnly ? 'Confirm order' : signup ? 'Confirm signup and set password' : 'Verify email and set password' }}
      </button>
    </form>
    <p v-else-if="error" class="error" role="alert">{{ error }}</p>
    <p v-else role="alert">Open the verification link from your email to continue.</p>
    <p v-if="!signup && !orderOnly && (!token || error)">
      <RouterLink :to="{ name: 'request-verification' }" replace>Request a verification email</RouterLink>
    </p>
    <p><RouterLink :to="{ name: 'login' }" replace>Back to sign-in</RouterLink></p>
  </Card>
</template>
