<script setup lang="ts">
import { DEFAULT_BRAND_NAME } from '../branding'

defineProps<{ logo?: string | null; name?: string; compact?: boolean; large?: boolean }>()
</script>

<template>
  <img v-if="logo" class="brand-logo brand-logo-custom" :src="logo" :alt="name || DEFAULT_BRAND_NAME" width="36" height="36">
  <img v-else-if="compact" class="brand-logo brand-logo-icon" :src="'/favicon-32.png'" :srcset="'/favicon-32.png 1x, /icon-192.png 2x'" :alt="DEFAULT_BRAND_NAME" width="32" height="32">
  <template v-else>
    <img class="brand-logo brand-logo-wordmark brand-logo-light" :class="{ 'brand-logo-large': large }"
      :src="large ? '/brand/wordmark-light@2x.webp' : '/brand/wordmark-light.webp'"
      :srcset="large ? undefined : '/brand/wordmark-light.webp 1x, /brand/wordmark-light@2x.webp 2x'"
      :alt="DEFAULT_BRAND_NAME" width="185" height="72">
    <img class="brand-logo brand-logo-wordmark brand-logo-dark" :class="{ 'brand-logo-large': large }"
      :src="large ? '/brand/wordmark-dark@2x.webp' : '/brand/wordmark-dark.webp'"
      :srcset="large ? undefined : '/brand/wordmark-dark.webp 1x, /brand/wordmark-dark@2x.webp 2x'"
      :alt="DEFAULT_BRAND_NAME" width="185" height="72">
  </template>
</template>

<style>
.brand-logo { display: block; flex: none; object-fit: contain; }
.brand-logo-dark, :root[data-theme='dark'] .brand-logo-light { display: none; }
:root[data-theme='dark'] .brand-logo-dark { display: block; }
.brand-logo-wordmark { width: 112px; height: 36px; max-width: 100%; }
.brand-logo-wordmark.brand-logo-large { width: 224px; height: auto; }
.brand-logo-custom { max-width: 36px; max-height: 36px; }
</style>
