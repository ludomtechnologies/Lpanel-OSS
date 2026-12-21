import { formatMinorUnits } from './format'

export function formatBillingAmount(cents: string, currency: string) {
  return `${currency} ${formatMinorUnits(BigInt(cents))}`
}
