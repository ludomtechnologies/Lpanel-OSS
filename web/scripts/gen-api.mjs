import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { URL } from 'node:url'
import openapiTS, { astToString, COMMENT_HEADER, NUMBER, STRING } from 'openapi-typescript'
import ts from 'typescript'

const schema = execFileSync('uv', [
  'run', '--frozen', 'python', '../web/scripts/admin_contract.py',
], { cwd: new URL('../../api/', import.meta.url), encoding: 'utf8' })

const types = await openapiTS(JSON.parse(schema), {
  alphabetize: true,
  defaultNonNullable: false,
  transform(parameter, { path }) {
    // URL parameters can carry the full integer as decimal text without rounding in JavaScript.
    if (/\/parameters\/(path|query)\//.test(path ?? '') && parameter.type === 'integer' && parameter.maximum > Number.MAX_SAFE_INTEGER) {
      return ts.factory.createUnionTypeNode([NUMBER, STRING])
    }
  },
})
writeFileSync(new URL('../src/shared/api/schema.ts', import.meta.url), COMMENT_HEADER + astToString(types))
