# HONO FRAMEWORK - COMPREHENSIVE SECURITY AUDIT REPORT
## Part 3: Medium & Low Severity Vulnerabilities

---

## 🟡 MEDIUM SEVERITY VULNERABILITIES

### VULN-03: Information Disclosure - JWT in Error Messages

**Severity:** MEDIUM
**CVSS:** 5.3
**CWE:** CWE-209 (Information Exposure Through Error Message)

#### Affected Files
1. `src/utils/jwt/types.ts` - Lines 15, 22, 29, 66
2. `src/middleware/jwt/jwt.ts` - Line 165

#### Vulnerability Description

Full JWT tokens are exposed in error messages and HTTP headers:

```typescript
// File: src/utils/jwt/types.ts

class JwtTokenInvalid extends Error {
  constructor(token: string) {
    super(`invalid JWT token: ${token}`)  // ❌ Leaks full token
  }
}

class JwtTokenNotBefore extends Error {
  constructor(token: string) {
    super(`token (${token}) is being used before it's valid`)  // ❌
  }
}

class JwtTokenExpired extends Error {
  constructor(token: string) {
    super(`token (${token}) expired`)  // ❌
  }
}

class JwtTokenSignatureMismatched extends Error {
  constructor(token: string) {
    super(`token(${token}) signature mismatched`)  // ❌
  }
}
```

```typescript
// File: src/middleware/jwt/jwt.ts:165

return new Response('Unauthorized', {
  headers: {
    'WWW-Authenticate': `Bearer realm="${opts.ctx.req.url}",error="${opts.error}"`
    //                                      ^^^^^^^^^^^^^^^^
    //                                      Leaks full URL with query params
  },
})
```

#### Attack Scenario

1. **Error Logging:**
   ```javascript
   try {
     await Jwt.verify(expiredToken, secret)
   } catch (e) {
     console.error(e.message)
     // Logs: "token (eyJhbGci...) expired"
     // Full JWT visible in logs
   }
   ```

2. **WWW-Authenticate Header:**
   ```http
   GET /api/secret?api_key=sk_live_abc123&session=xyz789
   Authorization: Bearer invalid_token

   HTTP/1.1 401 Unauthorized
   WWW-Authenticate: Bearer realm="https://example.com/api/secret?api_key=sk_live_abc123&session=xyz789"
   ```

#### Impact

**Information Leaked:**
- Complete JWT tokens (even if expired/invalid)
- User identity from payload
- Roles and permissions
- Secrets in URL query parameters
- Internal API endpoints

**Consequences:**
- Token replay attacks
- Session hijacking
- API key exposure
- Compliance violations (PCI-DSS, GDPR)

#### Remediation

```typescript
// Fixed version - only log metadata
class JwtTokenExpired extends Error {
  constructor(token: string) {
    const payload = JSON.parse(atob(token.split('.')[1]))
    super(`JWT expired: sub=${payload.sub}, exp=${payload.exp}`)  // ✅ Metadata only
  }
}

// Fixed WWW-Authenticate
const url = new URL(opts.ctx.req.url)
'WWW-Authenticate': `Bearer realm="${url.origin}",error="${opts.error}"`  // ✅ Origin only
```

---

### VULN-04: Unbounded Cache Memory Exhaustion

**Severity:** MEDIUM
**CVSS:** 5.3
**CWE:** CWE-400 (Uncontrolled Resource Consumption)

#### Affected Files
1. `src/router/reg-exp-router/router.ts` - Line 19-31
2. `src/utils/url.ts` - Line 50

#### Vulnerability Description

```typescript
// File: src/router/reg-exp-router/router.ts:19
let wildcardRegExpCache: Record<string, RegExp> = Object.create(null)

function buildWildcardRegExp(path: string): RegExp {
  return (wildcardRegExpCache[path] ??= new RegExp(
    path === '*' ? '' : `^${path.replace(...))}$`
  ))
}
// Cache grows indefinitely until line 219

// File: src/utils/url.ts:50
const patternCache: { [key: string]: Pattern } = {}
// Never cleared, grows forever
```

#### Attack Scenario

```javascript
// Attacker registers many unique routes
for (let i = 0; i < 100000; i++) {
  app.get(`/route${i}/*`, handler)
  app.get(`/:param${i}{[a-z]+}`, handler)
}
// Memory consumption: ~100MB - 1GB
// Cache size: 200,000 entries
```

#### Impact

- Memory exhaustion
- Garbage collection pressure
- Potential OOM crashes
- Performance degradation

#### Remediation

**Implement LRU Cache:**

```typescript
class LRUCache<K, V> {
  private cache = new Map<K, V>()
  private maxSize: number

  constructor(maxSize: number = 1000) {
    this.maxSize = maxSize
  }

  get(key: K): V | undefined {
    const value = this.cache.get(key)
    if (value !== undefined) {
      // Move to end (most recent)
      this.cache.delete(key)
      this.cache.set(key, value)
    }
    return value
  }

  set(key: K, value: V): void {
    if (this.cache.has(key)) {
      this.cache.delete(key)
    } else if (this.cache.size >= this.maxSize) {
      // Remove oldest (first) entry
      const firstKey = this.cache.keys().next().value
      this.cache.delete(firstKey)
    }
    this.cache.set(key, value)
  }
}

// Usage:
const patternCache = new LRUCache<string, Pattern>(1000)
```

---

### VULN-05: Path Traversal in Decoded Parameters

**Severity:** MEDIUM
**CVSS:** 6.5
**CWE:** CWE-22 (Path Traversal)

#### Affected File
`src/request.ts` - Lines 104-108

#### Vulnerability Description

```typescript
#getDecodedParam(key: string): string | undefined {
  const paramKey = this.#matchResult[0][this.routeIndex][1][key]
  const param = this.#getParamValue(paramKey)
  // ❌ No validation after decoding
  return param && /\%/.test(param) ? tryDecodeURIComponent(param) : param
}
```

#### Attack Scenario

```javascript
// Route definition
app.get('/files/:filename', (c) => {
  const filename = c.req.param('filename')
  // ❌ Dangerous if used in file operations
  return c.text(fs.readFileSync(`./uploads/${filename}`))
})

// Attack request
GET /files/..%2F..%2Fetc%2Fpasswd
// After decode: ../../etc/passwd
// File read: /etc/passwd
```

#### Impact

- Arbitrary file read
- Directory traversal
- Access to sensitive files
- Potential RCE if combined with file upload

#### Remediation

```typescript
#getDecodedParam(key: string): string | undefined {
  const paramKey = this.#matchResult[0][this.routeIndex][1][key]
  const param = this.#getParamValue(paramKey)
  const decoded = param && /\%/.test(param) ? tryDecodeURIComponent(param) : param

  // ✅ Validate no path traversal
  if (decoded && /(?:^|[\/\\])\.\.(?:$|[\/\\])/.test(decoded)) {
    throw new HTTPException(400, { message: 'Invalid path parameter' })
  }

  return decoded
}
```

---

### VULN-06: Double URL Encoding Bypass

**Severity:** MEDIUM
**CVSS:** 5.3
**CWE:** CWE-173 (Improper Handling of Alternate Encoding)

#### Affected File
`src/utils/url.ts` - Line 118

#### Vulnerability Description

```typescript
return tryDecodeURI(
  path.includes('%25') ? path.replace(/%25/g, '%2525') : path
)
```

Special handling of `%25` can be exploited:

```
Request: /path/%252e%252e%252f
After %25 -> %2525: /path/%252525e%252525e%252f
After decode: /path/%2e%2e%2f
If decoded again: /path/../
```

#### Remediation

```typescript
// Single decode with validation
const decoded = tryDecodeURI(path)
if (decoded.includes('%')) {
  // Still has encoded characters, potential attack
  throw new HTTPException(400, { message: 'Invalid encoding' })
}
return decoded
```

---

### VULN-07: CORS Permissive Default

**Severity:** MEDIUM
**CVSS:** 5.3
**CWE:** CWE-346 (Origin Validation Error)

#### Affected File
`src/middleware/cors/index.ts` - Lines 64-69

```typescript
const defaults: CORSOptions = {
  origin: '*',  // ❌ Too permissive
  allowMethods: ['GET', 'HEAD', 'PUT', 'POST', 'DELETE', 'PATCH'],
  // ...
}
```

#### Impact

- All origins allowed by default
- Potential CSRF if credentials used
- Confused deputy attacks

#### Remediation

```typescript
// Require explicit origin configuration
export const cors = (options: CORSOptions = {}) => {
  if (!options.origin) {
    throw new Error('CORS origin must be explicitly configured')
  }
  // ... or at minimum log a warning
}
```

---

## 🔵 LOW SEVERITY ISSUES

### VULN-08: MD5 Exposed as Cryptographic Function

**Severity:** LOW
**CWE:** CWE-327 (Use of Broken Cryptographic Algorithm)
**File:** `src/utils/crypto.ts:27-31`

```typescript
export const md5 = async (data: Data): Promise<string | null> => {
  const algorithm: Algorithm = { name: 'MD5', alias: 'md5' }
  return await createHash(data, algorithm)
}
```

**Issue:** Developers might use MD5 for passwords/signatures

**Remediation:** Add JSDoc warning:

```typescript
/**
 * MD5 hash function
 * ⚠️  WARNING: MD5 is cryptographically broken. Use ONLY for:
 * - ETag generation
 * - Non-cryptographic checksums
 *
 * DO NOT USE for:
 * - Password hashing (use bcrypt/argon2)
 * - Digital signatures (use SHA-256+)
 * - HMAC (use SHA-256+)
 */
export const md5 = async (data: Data): Promise<string | null> => {
  // ...
}
```

---

### VULN-09: Form Data Nested Object Depth

**Severity:** LOW
**CWE:** CWE-400 (Resource Consumption)
**File:** `src/utils/body.ts:224`

```typescript
nestedForm[key] = Object.create(null)
```

**Attack:** `a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q.r.s.t.u.v.w.x.y.z=value`

**Remediation:**

```typescript
const MAX_DEPTH = 10

function setNestedValue(obj: any, path: string[], value: any, depth = 0) {
  if (depth > MAX_DEPTH) {
    throw new Error(`Maximum nesting depth (${MAX_DEPTH}) exceeded`)
  }
  // ... existing logic with depth tracking
}
```

---

### VULN-10: Content-Type ReDoS

**Severity:** LOW
**CWE:** CWE-1333 (ReDoS)
**File:** `src/validator/validator.ts:23-25`

```typescript
const jsonRegex = /^application\/([a-z-\.]+\+)?json(;\s*[a-zA-Z0-9\-]+\=([^;]+))*$/
```

**Attack:** `Content-Type: application/json; a=b; a=b; a=b; ...` (many params)

**Remediation:**

```typescript
// Simple prefix matching
if (!contentType.startsWith('application/json')) {
  throw new HTTPException(400)
}
```

---

### VULN-11: Base64 Decode Inefficiency

**Severity:** LOW
**File:** `src/utils/encode.ts:28-33`

```typescript
const half = binary.length / 2
for (let i = 0, j = binary.length - 1; i <= half; i++, j--) {
  bytes[i] = binary.charCodeAt(i)
  bytes[j] = binary.charCodeAt(j)
}
```

**Issue:** Middle element written twice for odd-length strings

**Remediation:**

```typescript
for (let i = 0, j = binary.length - 1; i < j; i++, j--) {
  bytes[i] = binary.charCodeAt(i)
  bytes[j] = binary.charCodeAt(j)
}
if (binary.length % 2) {
  bytes[half] = binary.charCodeAt(half)
}
```

---

### VULN-12: Silent Auth Errors

**Severity:** LOW
**CWE:** CWE-391 (Unchecked Error Condition)
**File:** `src/utils/basic-auth.ts:19`

```typescript
try {
  userPass = USER_PASS_REGEXP.exec(utf8Decoder.decode(decodeBase64(match[1])))
} catch {} // ❌ Silently ignored
```

**Remediation:**

```typescript
try {
  userPass = USER_PASS_REGEXP.exec(utf8Decoder.decode(decodeBase64(match[1])))
} catch (e) {
  // Log for monitoring
  console.warn('[BasicAuth] Failed to decode credentials:', e)
  return undefined
}
```

---

### VULN-13: Cookie Signature Magic Number

**Severity:** LOW
**File:** `src/utils/cookie.ts:130`

```typescript
if (signature.length !== 44 || !signature.endsWith('=')) {
  continue
}
```

**Issue:** Hardcoded `44` without explanation

**Remediation:**

```typescript
const HMAC_SHA256_BASE64_LENGTH = 44 // SHA-256 = 32 bytes = 44 base64 chars
if (signature.length !== HMAC_SHA256_BASE64_LENGTH || !signature.endsWith('=')) {
  continue
}
```

---

### VULN-14: Proxy Connection Header Processing

**Severity:** LOW
**CWE:** CWE-444 (HTTP Request Smuggling)
**File:** `src/helper/proxy/index.ts:60-78`

```typescript
if (connectionValue) {
  const headerNames = connectionValue.split(',').map((h) => h.trim())
  headerNames.forEach((headerName) => {
    headers.delete(headerName)  // ❌ Attacker controls deletion
  })
}
```

**Attack:** `Connection: Authorization, Cookie` → deletes auth headers

**Note:** Default mode (`strictConnectionProcessing: false`) ignores this header (SAFE)

**Remediation:** Document that strict mode should only be used in trusted environments

---

*Continued in Part 4: Threat Modeling*
