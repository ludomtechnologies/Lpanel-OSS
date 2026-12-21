<script setup lang="ts">
import PageHeader from '../../shared/components/PageHeader.vue'

defineProps<{ topic: 'domain' | 'email' }>()
</script>

<template>
  <section class="easy-touch">
    <PageHeader v-if="topic === 'domain'" title="Domain setup help" description="Connect your website without interrupting email or other services." />
    <PageHeader v-else title="Mail app setup help" description="Use the new address in your usual email app." />
    <section v-if="topic === 'domain'" class="card guided-card">
      <h3>Keep your existing domain provider</h3>
      <p>Open the DNS section at your registrar or current DNS provider. Set an address record for each website name shown on the connection page. Use the A type for IPv4 addresses and AAAA for IPv6 addresses.</p>
      <p>Check whether your provider expects the full website address or a name such as <code>@</code> for the main domain and <code>www</code> for a subdomain. Keep your mail and verification records in place.</p>
      <h3>Use hosting nameservers</h3>
      <p>If the connection page lists hosting nameservers, you can use them to manage DNS here. Copy the other records you need into the new zone before replacing the nameservers at the registrar.</p>
      <RouterLink class="button-link primary" :to="{ name: 'connect-domain' }">Return to domain setup</RouterLink>
    </section>
    <section v-else class="card guided-card">
      <h3>Add the address to your mail app</h3>
      <p>Choose manual setup with IMAP. Use the full email address as your username, the password you chose in the wizard, and SSL/TLS on port 993 for incoming mail.</p>
      <h3>Set up sending</h3>
      <p>Find your outgoing server under <RouterLink :to="{ name: 'mail' }">Email</RouterLink>. Choose STARTTLS on port 587 or SSL/TLS on port 465, then sign in with your full email address and mailbox password.</p>
      <RouterLink class="button-link primary" :to="{ name: 'mail' }">Return to email</RouterLink>
    </section>
  </section>
</template>
