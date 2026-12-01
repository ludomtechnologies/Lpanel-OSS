import type { LoginData } from './api/panel'

export const MAX_PASSWORD_LENGTH = 1024

export function validateLogin({ identifier, password }: LoginData): Partial<Record<keyof LoginData, string>> {
  const errors: Partial<Record<keyof LoginData, string>> = {}
  if (!identifier.trim()) errors.identifier = 'Enter your username or email address.'
  else if ([...identifier].length > 254) errors.identifier = 'Use 254 characters or fewer.'

  if (!password) errors.password = 'Enter your password.'
  else if ([...password].length > MAX_PASSWORD_LENGTH) errors.password = 'Use 1,024 characters or fewer.'
  return errors
}

export function validJobId(id: string) {
  const digits = id.replace(/^0+/, '')
  return /^[0-9]{1,19}$/.test(digits) && BigInt(digits) <= 9_223_372_036_854_775_807n
}
