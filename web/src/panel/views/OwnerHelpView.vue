<script setup lang="ts">
import { t } from '../../shared/i18n'
import PageHeader from '../../shared/components/PageHeader.vue'

defineProps<{ topic: 'domain' | 'email' }>()
</script>

<template>
  <section class="easy-touch">
    <PageHeader v-if="topic === 'domain'" :title="t('domainSetupHelp')" :description="t('connectYourWebsiteWithoutInterruptingEmailOr')" />
    <PageHeader v-else :title="t('mailAppSetupHelp')" :description="t('useTheNewAddressInYourUsual')" />
    <section v-if="topic === 'domain'" class="card guided-card">
      <h3>{{ t('keepYourExistingDomainProvider') }}</h3>
      <p>{{ t('openTheDnsSectionAtYourRegistrar') }}</p>
      <p>{{ t('checkWhetherYourProviderExpectsTheFull') }} <code>@</code> {{ t('forTheMainDomainAnd') }} <code>www</code> {{ t('forASubdomainKeepYourMailAnd') }}</p>
      <h3>{{ t('useHostingNameservers') }}</h3>
      <p>{{ t('ifTheConnectionPageListsHostingNameservers') }}</p>
      <RouterLink class="button-link primary" :to="{ name: 'connect-domain' }">{{ t('returnToDomainSetup') }}</RouterLink>
    </section>
    <section v-else class="card guided-card">
      <h3>{{ t('addTheAddressToYourMailApp') }}</h3>
      <p>{{ t('chooseManualSetupWithImapUseThe') }}</p>
      <h3>{{ t('setUpSending') }}</h3>
      <p>{{ t('findYourOutgoingServerUnder') }} <RouterLink :to="{ name: 'mail' }">{{ t('email') }}</RouterLink>{{ t('chooseStarttlsOnPort587OrSsl') }}</p>
      <RouterLink class="button-link primary" :to="{ name: 'mail' }">{{ t('returnToEmail') }}</RouterLink>
    </section>
  </section>
</template>
