import js from '@eslint/js'
import { defineConfig, globalIgnores } from 'eslint/config'
import vue from 'eslint-plugin-vue'
import tseslint from 'typescript-eslint'

import i18n from './scripts/i18n-lint.js'

export default defineConfig(
  globalIgnores(['dist/']),
  js.configs.recommended,
  tseslint.configs.recommended,
  vue.configs['flat/essential'],
  {
    files: ['**/*.vue'],
    languageOptions: {
      parserOptions: { parser: tseslint.parser },
    },
  },
  {
    files: ['src/panel/**/*.{vue,ts}', 'src/shared/**/*.{vue,ts}', 'src/admin/LoginView.vue', 'src/admin/views/EmailLinkView.vue'],
    ignores: ['src/shared/api/schema.ts', 'src/shared/i18n.ts'],
    plugins: { i18n },
    rules: { 'i18n/no-hardcoded-copy': 'error' },
  },
)
