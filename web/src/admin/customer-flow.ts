import { t } from '../shared/i18n'

import type { AdminSchema } from './api'

export function suggestedUsername(email: string, used: string[]) {
  const local = email.split('@')[0].toLowerCase().replace(/[^a-z0-9]/g, '').replace(/^\d+/, '')
  const prefix = `web${local}`.slice(0, 12)
  let name = prefix
  let number = 2
  const names = new Set(used)
  while (names.has(name)) {
    const suffix = String(number++)
    name = prefix.slice(0, 15 - suffix.length) + suffix
  }
  return name
}

export function customerDefaults(clients: AdminSchema['ClientView'][], plans: AdminSchema['AdminPlanView'][], used: string[]) {
  const client = clients.find(({ status }) => status === 'active')
  const plan = plans.find(({ is_public, max_sites }) => is_public && max_sites > 0) ?? plans.find(({ max_sites }) => max_sites > 0)
  return { clientId: client?.id, planId: plan?.id, username: client ? suggestedUsername(client.email ?? client.name, used) : '' }
}

export function customerSummary(customer: string, plan: string, domain: string, username: string) {
  return [
    { label: t('customer'), value: customer },
    { label: t('hostingPlan'), value: plan },
    { label: t('websiteAddress'), value: domain },
    { label: t('hostingAccountName'), value: username },
  ]
}
