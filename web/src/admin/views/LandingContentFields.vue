<script setup lang="ts">
import { computed } from 'vue'

import { useAdminApi, type AdminSchema } from '../api'
import { useSettingsResource } from '../resource'
import SettingsField from '../components/SettingsField.vue'
import type { LandingDraft } from './landing-settings'

const draft = defineModel<LandingDraft>({ required: true })
const { data: plans, pending, error, refresh } = useSettingsResource(useAdminApi().plans, 'Could not load plans.')
const published = computed(() => plans.value?.plans.filter((plan) => plan.is_public) ?? [])
const icons: Record<AdminSchema['LandingFeature']['icon'], string> = {
  shield: 'Shield',
  code: 'Code',
  apps: 'Apps',
  database: 'Database',
  lock: 'Lock',
  layout: 'Control panel',
}

function openInvalidDetails(event: globalThis.Event) {
  if (event.currentTarget instanceof globalThis.HTMLDetailsElement) event.currentTarget.open = true
}
</script>

<template>
  <section id="landing-page" class="admin-surface" aria-labelledby="landing-page-heading">
    <h3 id="landing-page-heading">Landing page</h3>
    <div>
      <SettingsField label="Promo bar">
        <input id="promo-bar" v-model.trim="draft.promo_text" maxlength="160">
      </SettingsField>
      <SettingsField label="Hero headline">
        <input id="hero-headline" v-model.trim="draft.hero_headline" maxlength="100">
      </SettingsField>
      <SettingsField label="Featured plan">
        <select id="featured-plan" v-model="draft.featured_plan_slug" :disabled="pending || !!error">
          <option :value="null">No featured plan</option>
          <option
            v-if="draft.featured_plan_slug && !published.some((plan) => plan.slug === draft.featured_plan_slug)"
            :value="draft.featured_plan_slug"
          >{{ draft.featured_plan_slug }} (unpublished)</option>
          <option v-for="plan in published" :key="plan.slug" :value="plan.slug">{{ plan.name }}</option>
        </select>
      </SettingsField>
      <p v-if="error" class="form-wide error" role="alert">
        {{ error }} <button type="button" @click="refresh">Retry plans</button>
      </p>
      <SettingsField label="Hero description" help="Leave hero fields blank to use the default copy.">
        <textarea id="hero-description" v-model.trim="draft.hero_subheadline" maxlength="320" rows="3" />
      </SettingsField>
      <SettingsField label="Public contact email">
        <input id="public-contact-email" v-model.trim="draft.contact_email" type="email" maxlength="254">
      </SettingsField>
      <SettingsField label="Terms URL">
        <input id="terms-url" v-model.trim="draft.terms_url" type="url" maxlength="2083">
      </SettingsField>
      <SettingsField label="Privacy URL">
        <input id="privacy-url" v-model.trim="draft.privacy_url" type="url" maxlength="2083">
      </SettingsField>
    </div>

    <details class="content-editor" @invalid.capture="openInvalidDetails">
      <summary id="hosting-features">Hosting features</summary>
      <p>Remove every feature to hide this section.</p>
      <template v-if="draft.features">
        <fieldset v-for="(feature, index) in draft.features" :key="index" class="form-grid content-entry">
          <legend>Feature {{ index + 1 }}</legend>
          <label class="field">Title
            <input v-model.trim="feature.title" required maxlength="80">
          </label>
          <label class="field">Icon
            <select v-model="feature.icon">
              <option v-for="(label, icon) in icons" :key="icon" :value="icon">{{ label }}</option>
            </select>
          </label>
          <label class="field form-wide">Description
            <textarea v-model.trim="feature.text" required maxlength="320" rows="2" />
          </label>
          <div class="actions form-wide">
            <button type="button" :aria-label="`Remove feature ${index + 1}`" @click="draft.features.splice(index, 1)">Remove</button>
          </div>
        </fieldset>
        <div class="actions">
          <button type="button" :disabled="draft.features.length >= 12" @click="draft.features.push({ title: '', text: '', icon: 'shield' })">Add feature</button>
          <button type="button" @click="draft.features = null">Use default features</button>
        </div>
      </template>
      <p v-else>Default features will be restored when you save.</p>
    </details>

    <details class="content-editor" @invalid.capture="openInvalidDetails">
      <summary id="landing-faq">Frequently asked questions</summary>
      <p>Remove every question to hide this section.</p>
      <template v-if="draft.faq">
        <fieldset v-for="(item, index) in draft.faq" :key="index" class="content-entry">
          <legend>Question {{ index + 1 }}</legend>
          <label class="field">Question
            <input v-model.trim="item.question" required maxlength="160">
          </label>
          <label class="field">Answer
            <textarea v-model.trim="item.answer" required maxlength="800" rows="3" />
          </label>
          <button type="button" :aria-label="`Remove question ${index + 1}`" @click="draft.faq.splice(index, 1)">Remove</button>
        </fieldset>
        <div class="actions">
          <button type="button" :disabled="draft.faq.length >= 12" @click="draft.faq.push({ question: '', answer: '' })">Add question</button>
          <button type="button" @click="draft.faq = null">Use default questions</button>
        </div>
      </template>
      <p v-else>Default questions will be restored when you save.</p>
    </details>
  </section>
</template>

<style scoped>
.content-editor {
  margin-top: 1rem;
  padding: .75rem 0 0;
  border-top: 1px solid var(--border);
}

.content-editor summary { font-weight: 650; }
.content-editor p { margin-block: .65rem; color: var(--muted); }
.content-entry { margin-bottom: 1rem; }
</style>
