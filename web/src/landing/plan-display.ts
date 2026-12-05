import type { PublicPlan } from './api'

export function priceAmount(plan: PublicPlan) {
  return (plan.price_cents / 100).toFixed(2)
}

export function pricePeriod(plan: PublicPlan) {
  return plan.period === 'monthly' ? 'month' : 'year'
}

export const planLimits = [
  { label: 'Sites', value: (plan: PublicPlan) => plan.max_sites },
  { label: 'Databases', value: (plan: PublicPlan) => plan.max_databases },
  { label: 'Storage', value: (plan: PublicPlan) => `${plan.disk_mb} MB` },
  { label: 'Bandwidth', value: (plan: PublicPlan) => `${plan.bandwidth_gb} GB` },
  { label: 'Inode limit', value: (plan: PublicPlan) => plan.inode_limit ?? 'Unlimited' },
  { label: 'Dedicated IPs', value: (plan: PublicPlan) => plan.dedicated_ips ?? 0 },
]
