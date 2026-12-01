<script setup lang="ts">
defineProps<{ dbUser: string; password: string }>()
defineEmits<{ copy: []; done: [] }>()
</script>

<template>
  <section aria-labelledby="generated-password-title">
    <h3 id="generated-password-title">Generated password</h3>
    <p>Copy the password for <strong>{{ dbUser }}</strong> before closing this section.</p>
    <label class="field">Password<input :value="password" readonly autocomplete="off" spellcheck="false"></label>
    <div class="actions">
      <button class="primary" type="button" @click="$emit('copy')">Copy password</button>
      <button type="button" @click="$emit('done')">Done</button>
    </div>
  </section>
</template>
