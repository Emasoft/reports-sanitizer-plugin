// WHY an own file (not pinned, offered upstream to Emasoft/secrets-shield-core): the pinned json-line test reaches stringSpans only through redactJsonLine, so this file calls stringSpans directly. No gate runs it; run it by hand with: bun test tests/ts
import { describe, expect, test } from "bun:test"

import { stringSpans } from "../../vendor/secrets-shield-core/core/patterns.ts"

describe("stringSpans", () => {
  test("an escaped quote does not end a string token", () => {
    // doc: {"a":"x\"y"}
    expect(stringSpans("{\"a\":\"x\\\"y\"}")).toEqual([[1, 4], [5, 11]])
  })
  test("an escaped backslash before a quote does end the token", () => {
    // doc: {"a":"x\\"}
    expect(stringSpans("{\"a\":\"x\\\\\"}")).toEqual([[1, 4], [5, 10]])
  })
  test("a backslash-n escape stays inside its token", () => {
    // doc: {"t":"a\nb"}
    expect(stringSpans("{\"t\":\"a\\nb\"}")).toEqual([[1, 4], [5, 11]])
  })
  test("a non-string token (true, 1) yields no span", () => {
    expect(stringSpans("{\"a\":true,\"b\":1}")).toEqual([[1, 4], [10, 13]])
  })
})
