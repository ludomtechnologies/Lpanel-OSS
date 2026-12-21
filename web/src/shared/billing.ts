export function formatBillingAmount(cents: string, currency: string) {
  const amount = BigInt(cents)
  const units = (amount / 100n).toLocaleString()
  const fraction = (amount % 100n).toString().padStart(2, '0')
  return `${currency} ${units}.${fraction}`
}
