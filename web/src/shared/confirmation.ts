import { shallowRef } from 'vue'

interface Confirmation {
  title: string
  message: string
  details?: string[]
  action: string
  danger?: boolean
  verification?: string
  run: () => void
}

export function useConfirmation() {
  const confirmation = shallowRef<Confirmation | null>(null)
  function closeConfirmation() {
    confirmation.value = null
  }
  function confirmAction() {
    const pending = confirmation.value
    closeConfirmation()
    pending?.run()
  }
  return { confirmation, closeConfirmation, confirmAction }
}
