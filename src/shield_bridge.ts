// Line-JSON bridge between sanitize_reports.py and the vendored secret shield core.
// Protocol: one request per line; one response per line, {"t": "<redacted text>", "h": {"<kind>": <count>}}.
// Every op is one vendor/secrets-shield-core/core/pipeline.ts redactAll call with a pass set. Request {"t": "<text>"} (no op) runs {secrets}. Request {"op": "home", "t": "<text>", "homes": ["<home literal>", ...]} runs {home}, which rewrites home paths (the hit kind is home-path). Request {"op": "cards", "t": "<text>"} runs {secrets, cards} in that order and merges the hits (the card hit kind is payment-card).
// Request {"op": "email", "t": "<text>"} runs {email} with the git clone addresses hidden too (the hit kind is email, the marker [JANITOR-REDACTED:email]).
// "homes" is read only when op is "home". Any other op is an error.
// A malformed request gets {"error": "<message>"} and exit 2. Nothing else is ever written to stdout.
//
// WHY the input is read as a byte stream and split on "\n" here, not with `for await (const line of console)`: one line is a whole
// report file, which can be several MB, and the line reader is not meant for that.
// WHY every error message is fixed text and never the exception's own message: JSON.parse quotes a fragment of the input in its
// message, and that message travels to the caller's stderr, so it could carry a secret.

import { redactAll } from '../vendor/secrets-shield-core/core/pipeline.ts'
import type { Pass, PassOptions } from '../vendor/secrets-shield-core/core/pipeline.ts'

const SECRETS_PASSES: ReadonlySet<Pass> = new Set<Pass>(['secrets'])
const CARDS_PASSES: ReadonlySet<Pass> = new Set<Pass>(['secrets', 'cards'])
const HOME_PASSES: ReadonlySet<Pass> = new Set<Pass>(['home'])
const EMAIL_PASSES: ReadonlySet<Pass> = new Set<Pass>(['email'])
// WHY cloneAddresses is 'hidden': report-sanitizer has always hidden a git clone address (the scp form: user git, an at sign, a host, a colon, then owner/repo); the core default keeps it visible (rule G), and this tool must never hide less than it did (TRDD-L1I0FP5T step B).
const EMAIL_OPTIONS: PassOptions = { email: { cloneAddresses: 'hidden' } }

const decoder = new TextDecoder('utf-8')

const fail = async (message: string): Promise<never> => {
  await Bun.write(Bun.stdout, JSON.stringify({ error: message }) + '\n')
  process.exit(2)
}

const handle = async (line: string): Promise<void> => {
  let request: unknown
  try {
    request = JSON.parse(line)
  } catch {
    return fail('request line is not valid JSON')
  }
  const fields = request as { t?: unknown; op?: unknown; homes?: unknown } | null
  const text = fields?.t
  if (typeof text !== 'string') return fail('request has no string field t')
  const op = fields?.op
  if (op !== undefined && op !== 'home' && op !== 'cards' && op !== 'email') return fail('unknown op')
  const homes = fields?.homes
  if (op === 'home' && !(Array.isArray(homes) && homes.every((h) => typeof h === 'string'))) return fail('homes is not an array of strings')
  let result: ReturnType<typeof redactAll>
  try {
    // WHY one redactAll call per op and no pass calls here: the pass order lives in vendor/secrets-shield-core/core/pipeline.ts only (TRDD-L1I0FP5T step A). The text op is the pass set {secrets}, "cards" is {secrets, cards} (a number inside a secret is already a marker when the card pass runs), "home" is {home} with the caller's home literals, "email" is {email} with EMAIL_OPTIONS (the only op that passes options). The other ops pass no homes: no pass but home reads them.
    result = redactAll(text, op === 'home' ? (homes as string[]) : [], op === 'home' ? HOME_PASSES : op === 'cards' ? CARDS_PASSES : op === 'email' ? EMAIL_PASSES : SECRETS_PASSES, op === 'email' ? EMAIL_OPTIONS : {})
  } catch (e) {
    // The thrower is redactAll now. WHY the per-op strings below are kept: they are the error text callers have always received; no test or caller in this repository matches them (a repository grep for each string finds only the throw below, 2026-11-17).
    return fail((op === 'home' ? 'redactHome threw ' : op === 'cards' ? 'redact or redactCards threw ' : op === 'email' ? 'redactEmails threw ' : 'redact threw ') + (e instanceof Error ? e.name : 'a non-error'))
  }
  await Bun.write(Bun.stdout, JSON.stringify({ t: result.text, h: result.hits }) + '\n')
}

let buffer = ''
let scanFrom = 0
for await (const chunk of Bun.stdin.stream()) {
  buffer += decoder.decode(chunk, { stream: true })
  for (let nl = buffer.indexOf('\n', scanFrom); nl !== -1; nl = buffer.indexOf('\n', scanFrom)) {
    await handle(buffer.slice(0, nl))
    buffer = buffer.slice(nl + 1)
    scanFrom = 0
  }
  scanFrom = buffer.length
}
buffer += decoder.decode()
if (buffer.length > 0) await handle(buffer)
