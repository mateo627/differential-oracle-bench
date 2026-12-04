/**
 * Two independent implementations (strict reference vs fast zero-Buffer portable)
 * for two failure-prone low-level primitives:
 *
 * 1. RFC 9110 HTTP structured comma-separated header list parser
 *    (respecting quoted strings, quoted-pair escapes, OWS trimming, empty element
 *    elision, and strict CTL/unclosed-quote/trailing-escape rejection).
 * 2. UTF-16 code-unit <-> UTF-8 byte-offset line/column mapper
 *    (handling ASCII, 2/3/4-byte UTF-8, surrogate pairs, lone surrogates as U+FFFD,
 *    LF / CRLF / CR line breaks, and mid-character boundary rejection).
 */

function isControlChar(code) {
  return (code < 0x20 && code !== 0x09) || code === 0x7f;
}

function isOws(code) {
  return code === 0x20 || code === 0x09;
}

// ============================================================================
// 1. RFC 9110 HTTP Structured Comma-Separated Header List Parsers
// ============================================================================

/**
 * Strict finite-state-machine reference implementation of RFC 9110 Section 5.6.1.2
 * and Section 5.6.4 header list splitting.
 */
export function parseHeaderListReference(input) {
  if (typeof input !== "string") {
    return { ok: false, error: "INVALID_INPUT", index: 0 };
  }

  const STATE_OUTSIDE = 0;
  const STATE_IN_QUOTE = 1;
  const STATE_IN_ESCAPE = 2;

  let state = STATE_OUTSIDE;
  let quoteStart = -1;
  let currentChars = [];
  const items = [];

  function flushCurrent() {
    let start = 0;
    let end = currentChars.length;
    while (start < end && isOws(currentChars[start].charCodeAt(0))) {
      start += 1;
    }
    while (end > start && isOws(currentChars[end - 1].charCodeAt(0))) {
      end -= 1;
    }
    if (end > start) {
      items.push(currentChars.slice(start, end).join(""));
    }
    currentChars = [];
  }

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    const code = ch.charCodeAt(0);

    if (isControlChar(code)) {
      return { ok: false, error: "INVALID_CONTROL_CHAR", index: i };
    }

    if (state === STATE_OUTSIDE) {
      if (ch === ",") {
        flushCurrent();
      } else if (ch === '"') {
        state = STATE_IN_QUOTE;
        quoteStart = i;
        currentChars.push(ch);
      } else {
        currentChars.push(ch);
      }
    } else if (state === STATE_IN_QUOTE) {
      if (ch === "\\") {
        state = STATE_IN_ESCAPE;
        currentChars.push(ch);
      } else if (ch === '"') {
        state = STATE_OUTSIDE;
        quoteStart = -1;
        currentChars.push(ch);
      } else {
        currentChars.push(ch);
      }
    } else {
      // STATE_IN_ESCAPE: char already validated against CTL above
      currentChars.push(ch);
      state = STATE_IN_QUOTE;
    }
  }

  if (state === STATE_IN_ESCAPE) {
    return { ok: false, error: "TRAILING_ESCAPE", index: input.length - 1 };
  }
  if (state === STATE_IN_QUOTE) {
    return { ok: false, error: "UNCLOSED_QUOTE", index: quoteStart };
  }

  flushCurrent();
  return { ok: true, items };
}

/**
 * Fast zero-Buffer, zero-regex, single-pass index-slicing RFC 9110 header list parser.
 */
export function parseHeaderListFast(input) {
  if (typeof input !== "string") {
    return { ok: false, error: "INVALID_INPUT", index: 0 };
  }

  const len = input.length;
  const items = [];
  let segStart = 0;
  let inQuote = false;
  let quoteStart = -1;

  for (let i = 0; i < len; i += 1) {
    const code = input.charCodeAt(i);

    if (code < 0x20 ? code !== 0x09 : code === 0x7f) {
      return { ok: false, error: "INVALID_CONTROL_CHAR", index: i };
    }

    if (inQuote) {
      if (code === 0x5c) {
        // Backslash escape inside quoted-string
        if (i + 1 >= len) {
          return { ok: false, error: "TRAILING_ESCAPE", index: i };
        }
        const nextCode = input.charCodeAt(i + 1);
        if (nextCode < 0x20 ? nextCode !== 0x09 : nextCode === 0x7f) {
          return { ok: false, error: "INVALID_CONTROL_CHAR", index: i + 1 };
        }
        i += 1;
      } else if (code === 0x22) {
        inQuote = false;
        quoteStart = -1;
      }
    } else if (code === 0x22) {
      inQuote = true;
      quoteStart = i;
    } else if (code === 0x2c) {
      let s = segStart;
      let e = i;
      while (s < e) {
        const c = input.charCodeAt(s);
        if (c !== 0x20 && c !== 0x09) break;
        s += 1;
      }
      while (e > s) {
        const c = input.charCodeAt(e - 1);
        if (c !== 0x20 && c !== 0x09) break;
        e -= 1;
      }
      if (e > s) {
        items.push(input.slice(s, e));
      }
      segStart = i + 1;
    }
  }

  if (inQuote) {
    return { ok: false, error: "UNCLOSED_QUOTE", index: quoteStart };
  }

  let s = segStart;
  let e = len;
  while (s < e) {
    const c = input.charCodeAt(s);
    if (c !== 0x20 && c !== 0x09) break;
    s += 1;
  }
  while (e > s) {
    const c = input.charCodeAt(e - 1);
    if (c !== 0x20 && c !== 0x09) break;
    e -= 1;
  }
  if (e > s) {
    items.push(input.slice(s, e));
  }

  return { ok: true, items };
}

// ============================================================================
// 2. UTF-16 Code-Unit <-> UTF-8 Byte-Offset Line/Column Mappers
// ============================================================================

function isHighSurrogate(code) {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code) {
  return code >= 0xdc00 && code <= 0xdfff;
}

/**
 * Reference UTF-16 <-> UTF-8 line/column mapper using Node.js Buffer.from(..., "utf8")
 * as ground-truth UTF-8 byte accounting and explicit per-offset tables.
 */
export function createLineMapperReference(text) {
  if (typeof text !== "string") {
    throw new TypeError("text must be a string");
  }

  const len = text.length;
  const utf16ToUtf8 = new Map();
  const utf8ToUtf16 = new Map();
  const lineStartsUtf16 = [0];
  const lineStartsUtf8 = [0];

  let byteCursor = 0;
  let i = 0;

  while (i < len) {
    utf16ToUtf8.set(i, byteCursor);
    utf8ToUtf16.set(byteCursor, i);

    const c1 = text.charCodeAt(i);
    if (c1 === 0x0d) {
      // CR or CRLF
      if (i + 1 < len && text.charCodeAt(i + 1) === 0x0a) {
        byteCursor += Buffer.from("\r", "utf8").length;
        utf16ToUtf8.set(i + 1, byteCursor);
        utf8ToUtf16.set(byteCursor, i + 1);
        byteCursor += Buffer.from("\n", "utf8").length;
        i += 2;
      } else {
        byteCursor += Buffer.from("\r", "utf8").length;
        i += 1;
      }
      lineStartsUtf16.push(i);
      lineStartsUtf8.push(byteCursor);
      continue;
    }

    if (c1 === 0x0a) {
      byteCursor += Buffer.from("\n", "utf8").length;
      i += 1;
      lineStartsUtf16.push(i);
      lineStartsUtf8.push(byteCursor);
      continue;
    }

    if (isHighSurrogate(c1) && i + 1 < len && isLowSurrogate(text.charCodeAt(i + 1))) {
      const pair = text.slice(i, i + 2);
      byteCursor += Buffer.from(pair, "utf8").length;
      i += 2;
    } else {
      const unit = text.slice(i, i + 1);
      byteCursor += Buffer.from(unit, "utf8").length;
      i += 1;
    }
  }

  const totalUtf8Bytes = byteCursor;
  utf16ToUtf8.set(len, totalUtf8Bytes);
  utf8ToUtf16.set(totalUtf8Bytes, len);

  function utf16ToUtf8Offset(offset) {
    if (!Number.isInteger(offset) || offset < 0 || offset > len) {
      return { ok: false, error: "OUT_OF_RANGE" };
    }
    if (!utf16ToUtf8.has(offset)) {
      return { ok: false, error: "MID_SURROGATE_PAIR" };
    }
    return { ok: true, utf8Offset: utf16ToUtf8.get(offset) };
  }

  function utf8ToUtf16Offset(byteOffset) {
    if (!Number.isInteger(byteOffset) || byteOffset < 0 || byteOffset > totalUtf8Bytes) {
      return { ok: false, error: "OUT_OF_RANGE" };
    }
    if (!utf8ToUtf16.has(byteOffset)) {
      return { ok: false, error: "MID_UTF8_SEQUENCE" };
    }
    return { ok: true, utf16Offset: utf8ToUtf16.get(byteOffset) };
  }

  function positionAtUtf16(offset) {
    const conv = utf16ToUtf8Offset(offset);
    if (!conv.ok) {
      return conv;
    }
    let line = 0;
    for (let l = 0; l < lineStartsUtf16.length; l += 1) {
      if (lineStartsUtf16[l] <= offset) {
        line = l;
      } else {
        break;
      }
    }
    return {
      ok: true,
      line,
      columnUtf16: offset - lineStartsUtf16[line],
      columnUtf8: conv.utf8Offset - lineStartsUtf8[line],
      utf16Offset: offset,
      utf8Offset: conv.utf8Offset
    };
  }

  function positionAtUtf8(byteOffset) {
    const conv = utf8ToUtf16Offset(byteOffset);
    if (!conv.ok) {
      return conv;
    }
    return positionAtUtf16(conv.utf16Offset);
  }

  return {
    totalUtf16Units: len,
    totalUtf8Bytes,
    lineCount: lineStartsUtf16.length,
    utf16ToUtf8Offset,
    utf8ToUtf16Offset,
    positionAtUtf16,
    positionAtUtf8
  };
}

function binarySearchFloor(arr, target) {
  let lo = 0;
  let hi = arr.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (arr[mid] <= target) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return hi;
}

/**
 * Fast zero-Buffer, portable UTF-16 <-> UTF-8 line/column mapper.
 * Uses pure code-unit arithmetic, O(lines) Int32Array line-start tables,
 * and O(log L) binary search + tight intra-line scan.
 */
export function createLineMapperFast(text) {
  if (typeof text !== "string") {
    throw new TypeError("text must be a string");
  }

  const len = text.length;
  const starts16 = [0];
  const starts8 = [0];

  let byteCursor = 0;
  let i = 0;

  while (i < len) {
    const c = text.charCodeAt(i);
    if (c < 0x80) {
      if (c === 0x0d) {
        if (i + 1 < len && text.charCodeAt(i + 1) === 0x0a) {
          byteCursor += 2;
          i += 2;
        } else {
          byteCursor += 1;
          i += 1;
        }
        starts16.push(i);
        starts8.push(byteCursor);
        continue;
      }
      if (c === 0x0a) {
        byteCursor += 1;
        i += 1;
        starts16.push(i);
        starts8.push(byteCursor);
        continue;
      }
      byteCursor += 1;
      i += 1;
    } else if (c < 0x800) {
      byteCursor += 2;
      i += 1;
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < len) {
      const c2 = text.charCodeAt(i + 1);
      if (c2 >= 0xdc00 && c2 <= 0xdfff) {
        byteCursor += 4;
        i += 2;
      } else {
        // Lone high surrogate encodes as U+FFFD (3 UTF-8 bytes)
        byteCursor += 3;
        i += 1;
      }
    } else {
      byteCursor += 3;
      i += 1;
    }
  }

  const totalUtf8Bytes = byteCursor;
  const lineStartsUtf16 = Int32Array.from(starts16);
  const lineStartsUtf8 = Int32Array.from(starts8);

  function utf16ToUtf8Offset(offset) {
    if (!Number.isInteger(offset) || offset < 0 || offset > len) {
      return { ok: false, error: "OUT_OF_RANGE" };
    }
    if (offset === len) {
      return { ok: true, utf8Offset: totalUtf8Bytes };
    }
    const line = binarySearchFloor(lineStartsUtf16, offset);
    let idx = lineStartsUtf16[line];
    let bytes = lineStartsUtf8[line];

    while (idx < offset) {
      const c = text.charCodeAt(idx);
      if (c < 0x80) {
        bytes += 1;
        idx += 1;
      } else if (c < 0x800) {
        bytes += 2;
        idx += 1;
      } else if (c >= 0xd800 && c <= 0xdbff && idx + 1 < len) {
        const c2 = text.charCodeAt(idx + 1);
        if (c2 >= 0xdc00 && c2 <= 0xdfff) {
          if (idx + 1 === offset) {
            return { ok: false, error: "MID_SURROGATE_PAIR" };
          }
          bytes += 4;
          idx += 2;
        } else {
          bytes += 3;
          idx += 1;
        }
      } else {
        bytes += 3;
        idx += 1;
      }
    }
    return { ok: true, utf8Offset: bytes };
  }

  function utf8ToUtf16Offset(byteOffset) {
    if (!Number.isInteger(byteOffset) || byteOffset < 0 || byteOffset > totalUtf8Bytes) {
      return { ok: false, error: "OUT_OF_RANGE" };
    }
    if (byteOffset === totalUtf8Bytes) {
      return { ok: true, utf16Offset: len };
    }
    const line = binarySearchFloor(lineStartsUtf8, byteOffset);
    let idx = lineStartsUtf16[line];
    let bytes = lineStartsUtf8[line];

    while (bytes < byteOffset) {
      const c = text.charCodeAt(idx);
      let stepBytes;
      let stepUnits;
      if (c < 0x80) {
        stepBytes = 1;
        stepUnits = 1;
      } else if (c < 0x800) {
        stepBytes = 2;
        stepUnits = 1;
      } else if (c >= 0xd800 && c <= 0xdbff && idx + 1 < len) {
        const c2 = text.charCodeAt(idx + 1);
        if (c2 >= 0xdc00 && c2 <= 0xdfff) {
          stepBytes = 4;
          stepUnits = 2;
        } else {
          stepBytes = 3;
          stepUnits = 1;
        }
      } else {
        stepBytes = 3;
        stepUnits = 1;
      }

      if (bytes + stepBytes > byteOffset) {
        return { ok: false, error: "MID_UTF8_SEQUENCE" };
      }
      bytes += stepBytes;
      idx += stepUnits;
    }

    return { ok: true, utf16Offset: idx };
  }

  function positionAtUtf16(offset) {
    const conv = utf16ToUtf8Offset(offset);
    if (!conv.ok) {
      return conv;
    }
    const line = binarySearchFloor(lineStartsUtf16, offset);
    return {
      ok: true,
      line,
      columnUtf16: offset - lineStartsUtf16[line],
      columnUtf8: conv.utf8Offset - lineStartsUtf8[line],
      utf16Offset: offset,
      utf8Offset: conv.utf8Offset
    };
  }

  function positionAtUtf8(byteOffset) {
    const conv = utf8ToUtf16Offset(byteOffset);
    if (!conv.ok) {
      return conv;
    }
    const line = binarySearchFloor(lineStartsUtf16, conv.utf16Offset);
    return {
      ok: true,
      line,
      columnUtf16: conv.utf16Offset - lineStartsUtf16[line],
      columnUtf8: byteOffset - lineStartsUtf8[line],
      utf16Offset: conv.utf16Offset,
      utf8Offset: byteOffset
    };
  }

  return {
    totalUtf16Units: len,
    totalUtf8Bytes,
    lineCount: lineStartsUtf16.length,
    utf16ToUtf8Offset,
    utf8ToUtf16Offset,
    positionAtUtf16,
    positionAtUtf8
  };
}
