<script setup lang="ts">
import { Translation } from 'vue-i18n'
import { t, type MessageKey } from '../shared/i18n'

import { RouterLink } from 'vue-router'

import { useLandingSite } from './site'

defineProps<{ titleKey: MessageKey; messageKey?: MessageKey; signupRecovery?: boolean }>()
const { data: site } = useLandingSite()
</script>

<template>
  <section class="landing-card landing-notice">
    <h1>{{ t(titleKey) }}</h1>
    <p v-if="messageKey">{{ t(messageKey) }}</p>
    <p v-if="signupRecovery && site?.signups_open">
      {{ t('ifTheEmailIsMissingOrTheLinkHas') }}
    </p>
    <Translation v-if="signupRecovery && site?.panel_url" scope="global" tag="p" keypath="verificationEmailRecovery">
      <template #link>
        <a :href="`${site.panel_url}request-verification`" referrerpolicy="no-referrer">{{ t('requestAVerificationEmail') }}</a>
      </template>
    </Translation>
    <RouterLink :to="{ name: 'home' }">{{ site?.signups_open ? t('backToHostingPlans') : t('backToHome') }}</RouterLink>
  </section>
</template>
