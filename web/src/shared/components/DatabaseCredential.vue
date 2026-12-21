<script setup lang="ts">
import { t } from '../i18n'
defineProps<{ dbUser: string; password: string }>()
defineEmits<{ copy: []; done: [] }>()
</script>

<template>
  <section aria-labelledby="generated-password-title">
    <h3 id="generated-password-title">{{ t('generatedPassword') }}</h3>
    <p>{{ t('copyThePasswordFor') }} <strong>{{ dbUser }}</strong> {{ t('beforeClosingThisSection') }}</p>
    <label class="field">{{ t('password') }}<input :value="password" readonly autocomplete="off" spellcheck="false"></label>
    <div class="actions">
      <button class="primary" type="button" @click="$emit('copy')">{{ t('copyPassword') }}</button>
      <button type="button" @click="$emit('done')">{{ t('done') }}</button>
    </div>
  </section>
</template>
