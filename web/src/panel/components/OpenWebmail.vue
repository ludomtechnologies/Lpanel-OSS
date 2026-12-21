<script setup lang="ts">
import { t } from '../../shared/i18n'
defineProps<{ url: string | null | undefined }>()
</script>

<template>
  <a v-if="url" class="button-link" :href="url" target="_blank" rel="noopener noreferrer">{{ t('openWebmail') }}</a>
</template>
