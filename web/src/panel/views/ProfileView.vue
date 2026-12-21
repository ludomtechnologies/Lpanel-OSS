<script setup lang="ts">
import { t } from '../../shared/i18n'
import PageHeader from '../../shared/components/PageHeader.vue'
import { computed, ref, watch } from 'vue'

import { ApiError } from '../../shared/api/panel'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useSessionStore } from '../../shared/session'
import { useToasts } from '../../shared/toasts'
import { MAX_PASSWORD_LENGTH, validateNewPassword } from '../../shared/validation'
import { useClientApi, type ClientSchema } from '../api'

const api = useClientApi()
const session = useSessionStore()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.profile, t('couldNotLoadYourProfile'))
const { busy, run } = useAction()
const sessionRejected = ref(false)
const profile = computed(() => {
  const loaded = data.value
  return loaded && !sessionRejected.value && loaded.user.id === session.user?.id ? loaded : null
})
const name = ref('')
const currentPassword = ref('')
const newPassword = ref('')
const confirmation = ref('')
const passwordError = ref('')

function clearPasswords() {
  currentPassword.value = ''
  newPassword.value = ''
  confirmation.value = ''
  passwordError.value = ''
}

watch(() => profile.value?.csrf_token, () => {
  name.value = profile.value?.user.name ?? ''
  clearPasswords()
})

function save(
  action: (loaded: ClientSchema['ClientProfileView'], signal: globalThis.AbortSignal) => Promise<void>,
  fallback: string,
  showApiError = true,
) {
  const loaded = profile.value
  if (!loaded) return
  void run(async (signal) => {
    try {
      await action(loaded, signal)
    } catch (error) {
      if (error instanceof ApiError && [401, 403].includes(error.status)) {
        sessionRejected.value = true
        return
      }
      throw error
    }
  }, fallback, showApiError)
}

function saveProfile() {
  const displayName = name.value
  if (!displayName) return
  save(async (loaded, signal) => {
    const user = await api.updateProfile({ name: displayName }, loaded.csrf_token, signal)
    if (signal.aborted || profile.value !== loaded) return
    if (user.id !== loaded.user.id || user.role !== 'client') {
      sessionRejected.value = true
      return
    }
    data.value = { ...loaded, user }
    session.user = user
    name.value = user.name
    toast.show(t('profileSaved'))
  }, t('couldNotSaveYourProfile'))
}

function savePassword() {
  passwordError.value = ''
  if (newPassword.value !== confirmation.value) {
    passwordError.value = t('enterTheSameNewPasswordInBoth')
    return
  }
  if (!currentPassword.value) return
  if ([...currentPassword.value].length > MAX_PASSWORD_LENGTH) {
    passwordError.value = t('use1024CharactersOrFewerFor')
    return
  }
  passwordError.value = validateNewPassword(newPassword.value)
  if (passwordError.value) return
  const body = { current_password: currentPassword.value, new_password: newPassword.value }
  save(async (loaded, signal) => {
    await api.changePassword(body, loaded.csrf_token, signal)
    if (signal.aborted || profile.value !== loaded) return
    clearPasswords()
    toast.show(t('passwordChangedYourApiKeysWereRevoked'))
  }, t('couldNotChangeYourPasswordCheckYour'), false)
}
</script>

<template>
  <section aria-labelledby="profile-title">
    <PageHeader :title="t('profile')" :description="t('manageYourPersonalDetailsAndPassword')" heading-id="profile-title" />
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <div v-if="profile" class="client-grid">
        <form class="client-surface" @submit.prevent="saveProfile">
          <h3>{{ t('personalDetails') }}</h3>
          <dl class="client-details">
            <dt>{{ t('emailAddress') }}</dt><dd>{{ profile.user.email }}</dd>
            <template v-if="profile.user.username"><dt>{{ t('username') }}</dt><dd>{{ profile.user.username }}</dd></template>
          </dl>
          <fieldset :disabled="busy">
            <div class="form-scroll-area">
              <label class="field">{{ t('name') }}<input id="profile-name" v-model.trim="name" required autocomplete="name"></label>
            </div>
            <div class="actions form-action-bar">
              <button class="primary" type="submit" :disabled="name === profile.user.name">{{ t('saveProfile') }}</button>
            </div>
          </fieldset>
        </form>
        <form class="client-surface" method="post" @submit.prevent="savePassword">
          <h3 id="change-password" tabindex="-1">{{ t('changePassword') }}</h3>
          <fieldset :disabled="busy">
            <div class="form-scroll-area">
              <label class="field">{{ t('currentPassword') }}
                <input id="current-password" v-model="currentPassword" type="password" required autocomplete="current-password">
              </label>
              <label class="field">{{ t('newPassword') }}
                <input id="new-password" v-model="newPassword" type="password" required autocomplete="new-password">
              </label>
              <label class="field">{{ t('confirmNewPassword') }}
                <input id="confirm-password" v-model="confirmation" type="password" required autocomplete="new-password">
              </label>
            </div>
            <p v-if="passwordError" class="error" role="alert">{{ passwordError }}</p>
            <div class="actions form-action-bar">
              <button class="primary" type="submit">{{ t('changePassword') }}</button>
            </div>
          </fieldset>
        </form>
      </div>
      <p v-else class="error" role="alert">{{ t('yourSessionChangedReloadThisPageBefore') }}</p>
    </ResourceState>
  </section>
</template>
