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
    files: ['src/**/*.{vue,ts,js}'],
    ignores: ['src/shared/api/schema.ts'],
    plugins: { i18n },
    rules: { 'i18n/no-hardcoded-copy': 'error' },
  },
  {
    files: ['src/**/*.html'],
    plugins: { i18n },
    processor: 'i18n/html',
  },
  {
    files: ['src/**/*.css'],
    plugins: { i18n },
    processor: 'i18n/css',
  },
)
