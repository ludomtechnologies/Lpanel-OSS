<script setup lang="ts">
import { formatNumber } from '../../shared/format'
import { t } from '../../shared/i18n'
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
    if (confirmOnly) error.value = t('thisSignupLinkHasExpiredSignUp')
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
      error.value = t('thisSignupLinkIsInvalidSignUp')
      return
    }
    review.value = details
  } catch (failure) {
    if (request.signal.aborted) return
    error.value = failure instanceof ApiError && failure.status === 400
      ? t('thisSignupLinkHasExpiredOrAlready')
      : t('couldNotLoadTheSignupDetailsReload')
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
      toasts.show(t('emailVerifiedYouCanNowSignIn'))
    }
  } catch (failure) {
    if (signal.aborted) return
    if (failure instanceof ApiError && failure.status === 409) {
      review.value = undefined
      error.value = t('thisPlanIsUnavailableOrItsTerms')
    } else if (failure instanceof ApiError && failure.status === 400) {
      error.value = signup.value || orderOnly.value
        ? t('thisSignupLinkHasExpiredOrAlready2')
        : t('thisVerificationLinkHasExpiredOrAlready')
    } else if (failure instanceof ApiError && failure.status === 402) {
      error.value = t('signupConfirmationIsCurrentlyUnavailableTryAgain')
    } else if (failure instanceof ApiError && failure.status === 429) {
      error.value = t('tooManyConfirmationAttemptsTryAgainLater')
    } else {
      error.value = orderOnly.value ? t('couldNotConfirmYourOrderPleaseTry') : t('couldNotVerifyYourEmailPleaseTry')
    }
  } finally {
    if (!signal.aborted) pending.value = false
  }
}
</script>

<template>
  <Card aria-labelledby="verify-email-title">
    <h2 id="verify-email-title">{{ orderOnly ? t('confirmYourHostingOrder') : t('verifyYourEmail') }}</h2>
    <p v-if="orderOnly && confirmed" role="status">{{ t('yourOrderWasConfirmedCheck') }} <a href="/billing">{{ t('billing') }}</a> {{ t('forAnyInvoiceToPay') }}</p>
    <p v-else-if="reviewing" role="status">{{ t('loadingSignupDetails') }}</p>
    <form v-else-if="token && (review || (!signup && !orderOnly))" method="post" @submit.prevent="verify">
      <dl v-if="review">
        <dt>{{ t('primaryDomain') }}</dt><dd>{{ review.primary_domain }}</dd>
        <dt>{{ t('plan') }}</dt><dd>{{ review.name }} ({{ review.slug }})</dd>
        <dt>{{ t('price') }}</dt><dd>{{ review.currency }} {{ formatNumber(review.price_cents / 100, { minimumFractionDigits: 2, maximumFractionDigits: 2 }) }} / {{ review.period === 'monthly' ? t('month') : t('year') }}</dd>
        <dt>{{ t('sites') }}</dt><dd>{{ formatNumber(review.max_sites) }}</dd>
        <dt>{{ t('databases') }}</dt><dd>{{ formatNumber(review.max_databases) }}</dd>
        <dt>{{ t('storage') }}</dt><dd>{{ formatNumber(review.disk_mb) }} MB</dd>
        <dt>{{ t('bandwidth') }}</dt><dd>{{ formatNumber(review.bandwidth_gb) }} GB</dd>
        <dt>{{ t('inodeLimit') }}</dt><dd>{{ review.inode_limit == null ? t('unlimited') : formatNumber(review.inode_limit) }}</dd>
        <dt>{{ t('dedicatedIps') }}</dt><dd>{{ formatNumber(review.dedicated_ips ?? 0) }}</dd>
      </dl>
      <label v-if="!orderOnly" class="field">{{ t('chooseYourPassword') }}
        <input v-model="password" type="password" autocomplete="new-password" :disabled="pending" required>
      </label>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button class="primary" type="submit" :disabled="pending">
        {{ pending ? t('submitting') : orderOnly ? t('confirmOrder') : signup ? t('confirmSignupAndSetPassword') : t('verifyEmailAndSetPassword') }}
      </button>
    </form>
    <p v-else-if="error" class="error" role="alert">{{ error }}</p>
    <p v-else role="alert">{{ t('openTheVerificationLinkFromYourEmail') }}</p>
    <p v-if="!signup && !orderOnly && (!token || error)">
      <RouterLink :to="{ name: 'request-verification' }" replace>{{ t('requestAVerificationEmail') }}</RouterLink>
    </p>
    <p><RouterLink :to="{ name: 'login' }" replace>{{ t('backToSignIn') }}</RouterLink></p>
  </Card>
</template>
