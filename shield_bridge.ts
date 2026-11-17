// Line-JSON bridge between sanitize_reports.py and the vendored secret shield core.
// Protocol: one request per line; one response per line, {"t": "<redacted text>", "h": {"<kind>": <count>}}.
// Request {"t": "<text>"} runs redact(). Request {"op": "home", "t": "<text>", "homes": ["<home literal>", ...]} runs redactHome(), which rewrites home paths (the hit kind is home-path).
// A request with no op is always redact(); "homes" is read only when op is "home".
// A malformed request gets {"error": "<message>"} and exit 2. Nothing else is ever written to stdout.
//
// WHY the input is read as a byte stream and split on "\n" here, not with `for await (const line of console)`: one line is a whole
// report file, which can be several MB, and the line reader is not meant for that.
// WHY every error message is fixed text and never the exception's own message: JSON.parse quotes a fragment of the input in its
// message, and that message travels to the caller's stderr, so it could carry a secret.

import { redactHome } from './core/home.ts'
import { redact } from './core/patterns.ts'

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
  if (op !== undefined && op !== 'home') return fail('unknown op')
  const homes = fields?.homes
  if (op === 'home' && !(Array.isArray(homes) && homes.every((h) => typeof h === 'string'))) return fail('homes is not an array of strings')
  let result: ReturnType<typeof redact>
  try {
    result = op === 'home' ? redactHome(text, homes as string[]) : redact(text)
  } catch (e) {
    return fail((op === 'home' ? 'redactHome threw ' : 'redact threw ') + (e instanceof Error ? e.name : 'a non-error'))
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
