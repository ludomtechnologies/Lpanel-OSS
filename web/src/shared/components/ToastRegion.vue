<script setup lang="ts">
import { t } from '../i18n'
import { CircleAlert, CircleCheck, X } from '@lucide/vue'

import { useToasts } from '../toasts'

const toast = useToasts()
</script>

<template>
  <div class="toast" :class="{ 'toast-visible': toast.message, 'toast-error': toast.tone === 'error' }">
    <component v-if="toast.message" :is="toast.tone === 'error' ? CircleAlert : CircleCheck" :size="18" aria-hidden="true" />
    <span role="status">{{ toast.message }}</span>
    <button v-if="toast.message" type="button" class="icon-button ghost" :aria-label="t('dismissNotification')" @click="toast.dismiss">
      <X :size="16" aria-hidden="true" />
    </button>
  </div>
</template>
