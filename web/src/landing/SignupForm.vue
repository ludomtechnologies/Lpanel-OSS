<script setup lang="ts">
import { t } from '../shared/i18n'

import { onScopeDispose, ref } from 'vue'
import { useRouter } from 'vue-router'

import { ApiError } from '../shared/api/panel'
import { useLandingApi } from './api'
import { useLandingSite } from './site'

const { slug, planRevision, csrfToken } = defineProps<{
  slug: string
  planRevision: string
  csrfToken: string
}>()
const api = useLandingApi()
const { refresh } = useLandingSite()
const router = useRouter()
const name = ref('')
const email = ref('')
const primaryDomain = ref('')
const honeypot = ref('')
const pending = ref(false)
const error = ref('')
const controller = new globalThis.AbortController()
onScopeDispose(() => controller.abort())

function signupError(failure: unknown) {
  if (failure instanceof ApiError) {
    switch (failure.status) {
      case 402: return t('signupIsCurrentlyUnavailable')
      case 403: return t('couldNotVerifyTheSignupRequestPleaseTryAgain')
      case 404: return t('thisPlanIsNoLongerAvailable')
      case 409: return t('thisPlanChangedReloadThePageAndReviewIt')
      case 422: return t('checkYourSignupDetailsAndTryAgain')
      case 429: return t('tooManySignupAttemptsTryAgainLater')
      case 503: return failure.message || t('signupEmailIsCurrentlyUnavailable')
    }
  }
  return t('couldNotSubmitYourSignupPleaseTryAgain')
}

async function submit() {
  if (pending.value) return
  error.value = ''
  if (!name.value || !email.value || !primaryDomain.value) {
    error.value = t('fillInAllRequiredFields')
    return
  }
  pending.value = true
  try {
    await api.signup({
      name: name.value,
      email: email.value,
      primary_domain: primaryDomain.value,
      plan_slug: slug,
      plan_revision: planRevision,
      honeypot: honeypot.value,
    }, csrfToken, controller.signal)
    if (controller.signal.aborted) return
    await router.replace({ name: 'check-email' })
  } catch (failure) {
    if (!controller.signal.aborted && failure instanceof ApiError && [402, 403].includes(failure.status)) {
      await refresh()
    }
    if (!controller.signal.aborted) error.value = signupError(failure)
  } finally {
    pending.value = false
  }
}
</script>

<template>
  <form class="landing-card" method="post" @submit.prevent="submit">
    <h2>{{ t('yourDetails') }}</h2>
    <fieldset :disabled="pending" class="landing-fields">
      <label class="field">{{ t('fullName') }}
        <input v-model.trim="name" autocomplete="name" required>
      </label>
      <label class="field">{{ t('emailAddress') }}
        <input v-model.trim="email" type="email" autocomplete="email" maxlength="254" required>
      </label>
      <label class="field">{{ t('primaryDomain') }}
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
      <label hidden>{{ t('leaveThisFieldBlank') }}
        <input v-model="honeypot" autocomplete="off" tabindex="-1">
      </label>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button class="primary" type="submit" :disabled="pending">
        {{ pending ? t('submitting') : t('signUp') }}
      </button>
    </fieldset>
  </form>
</template>
