<script setup lang="ts">
import { t } from '../../shared/i18n'

defineProps<{ busy: boolean; disabled?: boolean; label?: string; submit?: boolean }>()
defineEmits<{ discard: []; save: [] }>()
</script>

<template>
  <div class="settings-save actions" role="region" :aria-label="t('unsavedChanges')">
    <span class="settings-save-message">{{ t('unsavedChanges') }}</span>
    <button type="button" :disabled="busy" @click="$emit('discard')">{{ t('discard') }}</button>
    <button v-if="submit" class="primary" type="submit" :disabled="busy || disabled">{{ busy ? t('saving') : (label ?? t('saveChanges')) }}</button>
    <button v-else class="primary" type="button" :disabled="busy || disabled" @click="$emit('save')">{{ busy ? t('saving') : (label ?? t('saveChanges')) }}</button>
  </div>
</template>
