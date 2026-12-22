import { formatNumber } from '../shared/format'
import { t } from '../shared/i18n'

import type { PublicPlan } from './api'

export function priceAmount(plan: PublicPlan) {
  return formatNumber(plan.price_cents / 100, { minimumFractionDigits: 2, maximumFractionDigits: 2, useGrouping: false })
}

export function pricePeriod(plan: PublicPlan) {
  return plan.period === 'monthly' ? t('month') : t('year')
}

const formatLimit = (value: number) => formatNumber(value, { useGrouping: false })

export const planLimits = [
  { get label() { return t('sites') }, value: (plan: PublicPlan) => formatLimit(plan.max_sites) },
  { get label() { return t('databases') }, value: (plan: PublicPlan) => formatLimit(plan.max_databases) },
  { get label() { return t('storage') }, value: (plan: PublicPlan) => t('amountMb', { amount: formatLimit(plan.disk_mb) }) },
  { get label() { return t('bandwidth') }, value: (plan: PublicPlan) => t('amountGb', { amount: formatLimit(plan.bandwidth_gb) }) },
  { get label() { return t('inodeLimit') }, value: (plan: PublicPlan) => plan.inode_limit == null ? t('unlimited') : formatLimit(plan.inode_limit) },
  { get label() { return t('dedicatedIps') }, value: (plan: PublicPlan) => formatLimit(plan.dedicated_ips ?? 0) },
]
