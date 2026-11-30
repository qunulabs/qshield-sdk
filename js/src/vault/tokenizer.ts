/**
 * `client.vault.tokenizer` - the Data Tokenizer. A batch call answers per item,
 * in the order sent: one bad item is an error on its own result, never a thrown
 * failure, so check every result.
 */

import { ResponseNotUnderstood } from '../internal/codes.js'
import { fromEntry, ProtocolError } from '../internal/errors.js'
import type { Requester } from '../internal/requester.js'
import { array, bool, date, num, optStr, record, str } from './decode.js'

/** How a realm makes tokens: kept in the vault (`stored`) or computed by format-preserving encryption (`ff1`). */
export type TokenRealmMethod = 'stored' | 'ff1' | (string & {})

/** Whether a realm accepts calls. A disabled realm refuses every call but enable and delete. */
export type TokenRealmStatus = 'enabled' | 'disabled' | (string & {})

/** A Data Tokenizer realm. A null limit means the realm has none. */
export interface TokenRealm {
  readonly id: string
  readonly name: string
  readonly description?: string
  readonly method: TokenRealmMethod
  readonly dataTypes: readonly string[]
  /** One value always gets the same token (stored realms only). */
  readonly svst: boolean
  readonly versioned: boolean
  readonly fakeMarking: boolean
  readonly acceptInvalid: boolean
  readonly status: TokenRealmStatus
  readonly expiryDays: number | null
  readonly tokenCap: number | null
  readonly revealLimit: number | null
  readonly tokenCount: number
  /** The realm key's current version, when the response carries it (a list may leave it out). */
  readonly keyVersion?: number
  readonly createdAt: Date
  readonly updatedAt: Date
}

/** A realm just after its key rotated, with the key version new tokens now carry. */
export interface RotatedTokenRealm extends TokenRealm {
  readonly keyVersion: number
}

/** Why one item of a batch was refused. The rest of the batch is unaffected. */
export interface TokenItemError {
  /** The catalogue code, for example "EVT-042". */
  readonly code: string
  readonly message: string
  readonly description: string
}

/** One item of a tokenise or re-tokenise call: a token, or that item's own error. */
export type TokenOutcome =
  | { readonly ok: true; readonly token: string }
  | { readonly ok: false; readonly error: TokenItemError }

/** One item of a reveal call: the value, or that item's own error. */
export type RevealOutcome =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly error: TokenItemError }

/**
 * The answer of a tokenise or re-tokenise call, one result per item sent.
 * `keyVersion` is present for a versioned realm: keep it with the tokens, since
 * revealing them later needs it.
 */
export interface TokeniseResult {
  readonly results: readonly TokenOutcome[]
  readonly keyVersion?: number
}

/** The answer of a reveal call, one result per token sent. */
export interface RevealResult {
  readonly results: readonly RevealOutcome[]
}

/** How many of the named tokens the realm held and deleted. */
export interface DeletedTokens {
  readonly deleted: number
}

/** The workspace's lifetime tokenisation usage. A null limit means none. */
export interface TokenizerUsage {
  readonly used: number
  readonly limit: number | null
}

export interface ListTokenRealmsOptions {
  readonly signal?: AbortSignal
}

export interface CreateTokenRealmOptions {
  readonly name: string
  readonly description?: string
  /** Fixed once the realm exists, as are the data types and the four flags. */
  readonly method: TokenRealmMethod
  readonly dataTypes: readonly string[]
  readonly svst?: boolean
  readonly versioned?: boolean
  readonly fakeMarking?: boolean
  readonly acceptInvalid?: boolean
  readonly expiryDays?: number
  readonly tokenCap?: number
  readonly revealLimit?: number
  readonly signal?: AbortSignal
}

export interface GetTokenRealmOptions {
  readonly realmId: string
  readonly signal?: AbortSignal
}

/**
 * The editable settings. Leave a limit out to keep it, or pass null to remove it.
 * An empty description clears the description.
 */
export interface UpdateTokenRealmOptions {
  readonly realmId: string
  /** Required on every update, even when it does not change. */
  readonly name: string
  readonly description?: string
  readonly tokenCap?: number | null
  readonly revealLimit?: number | null
  readonly expiryDays?: number | null
  /** Accepts a change that expires stored tokens. Without it such a change is refused. */
  readonly confirm?: boolean
  readonly signal?: AbortSignal
}

export interface DisableTokenRealmOptions {
  readonly realmId: string
  readonly signal?: AbortSignal
}

export interface EnableTokenRealmOptions {
  readonly realmId: string
  /** Accepts that enabling expires the tokens whose expiry passed while disabled. */
  readonly confirm?: boolean
  readonly signal?: AbortSignal
}

export interface DeleteTokenRealmOptions {
  readonly realmId: string
  readonly signal?: AbortSignal
}

export interface RotateTokenRealmKeyOptions {
  readonly realmId: string
  readonly signal?: AbortSignal
}

export interface TokeniseOptions {
  readonly realmId: string
  readonly dataType: string
  readonly values: readonly string[]
  readonly signal?: AbortSignal
}

export interface RevealOptions {
  readonly realmId: string
  readonly tokens: readonly string[]
  /** Required for an ff1 realm; a stored realm checks it when given. */
  readonly dataType?: string
  /** Required for a versioned realm: the key version answered with the tokens. */
  readonly keyVersion?: number
  readonly signal?: AbortSignal
}

export interface ReTokeniseOptions {
  /** The realm that holds the tokens now. */
  readonly realmId: string
  readonly targetRealmId: string
  readonly tokens: readonly string[]
  readonly dataType: string
  /** Required when the source realm is versioned. */
  readonly keyVersion?: number
  readonly signal?: AbortSignal
}

export interface DeleteTokensOptions {
  readonly realmId: string
  readonly tokens: readonly string[]
  readonly signal?: AbortSignal
}

export interface TokenizerUsageOptions {
  readonly signal?: AbortSignal
}

/** The Data Tokenizer. Reached as `client.vault.tokenizer`. */
export class TokenizerNamespace {
  readonly #requester: Requester

  constructor(requester: Requester) {
    this.#requester = requester
  }

  /** Every realm in your workspace. */
  async list(options: ListTokenRealmsOptions = {}): Promise<TokenRealm[]> {
    const result = await this.#requester.json<unknown>({
      method: 'GET',
      path: '/api/v1/vault/tokenizer/realms',
      signal: options.signal,
    })
    return array(result.data, 'data').map(toRealm)
  }

  /** Creates a realm. */
  async create(options: CreateTokenRealmOptions): Promise<TokenRealm> {
    const result = await this.#requester.json<unknown>({
      method: 'POST',
      path: '/api/v1/vault/tokenizer/realms',
      body: {
        name: options.name,
        description: options.description,
        method: options.method,
        data_types: options.dataTypes,
        svst: options.svst,
        versioned: options.versioned,
        fake_marking: options.fakeMarking,
        accept_invalid: options.acceptInvalid,
        expiry_days: options.expiryDays,
        token_cap: options.tokenCap,
        reveal_limit: options.revealLimit,
      },
      signal: options.signal,
    })
    return toRealm(result.data)
  }

  /** Reads one realm. */
  async get(options: GetTokenRealmOptions): Promise<TokenRealm> {
    const result = await this.#requester.json<unknown>({
      method: 'GET',
      path: `/api/v1/vault/tokenizer/realms/${encodeURIComponent(options.realmId)}`,
      signal: options.signal,
    })
    return toRealm(result.data)
  }

  /**
   * Changes a realm's editable settings. A change that would expire stored tokens
   * is refused with a ConflictError of code EVT-048 unless `confirm` is true; its
   * `details.tokens_to_expire` holds the count as a decimal string. A call that
   * changes `expiryDays` or sets `confirm` is refused with a PermissionError of
   * code EVT-056 unless the caller may also delete tokens.
   */
  async update(options: UpdateTokenRealmOptions): Promise<TokenRealm> {
    const result = await this.#requester.json<unknown>({
      method: 'PUT',
      path: `/api/v1/vault/tokenizer/realms/${encodeURIComponent(options.realmId)}`,
      body: {
        name: options.name,
        description: options.description,
        token_cap: options.tokenCap,
        reveal_limit: options.revealLimit,
        expiry_days: options.expiryDays,
        confirm: options.confirm,
      },
      signal: options.signal,
    })
    return toRealm(result.data)
  }

  /** Stops a realm from answering calls until it is enabled again. */
  async disable(options: DisableTokenRealmOptions): Promise<TokenRealm> {
    const result = await this.#requester.json<unknown>({
      method: 'POST',
      path: `/api/v1/vault/tokenizer/realms/${encodeURIComponent(options.realmId)}/disable`,
      signal: options.signal,
    })
    return toRealm(result.data)
  }

  /**
   * Enables a disabled realm. If that would expire stored tokens it is refused
   * with a ConflictError of code EVT-048 unless `confirm` is true; its
   * `details.tokens_to_expire` holds the count as a decimal string. A call that
   * sets `confirm` is refused with a PermissionError of code EVT-056 unless the
   * caller may also delete tokens.
   */
  async enable(options: EnableTokenRealmOptions): Promise<TokenRealm> {
    const result = await this.#requester.json<unknown>({
      method: 'POST',
      path: `/api/v1/vault/tokenizer/realms/${encodeURIComponent(options.realmId)}/enable`,
      ...(options.confirm === undefined ? {} : { body: { confirm: options.confirm } }),
      signal: options.signal,
    })
    return toRealm(result.data)
  }

  /** Deletes a realm and every token it holds. Not reversible. */
  async delete(options: DeleteTokenRealmOptions): Promise<void> {
    await this.#requester.json<undefined>({
      method: 'DELETE',
      path: `/api/v1/vault/tokenizer/realms/${encodeURIComponent(options.realmId)}`,
      signal: options.signal,
    })
  }

  /** Rotates the realm's key. New tokens carry the returned key version. */
  async rotateKey(options: RotateTokenRealmKeyOptions): Promise<RotatedTokenRealm> {
    const result = await this.#requester.json<unknown>({
      method: 'POST',
      path: `/api/v1/vault/tokenizer/realms/${encodeURIComponent(options.realmId)}/rotate`,
      signal: options.signal,
    })
    const raw = record(result.data, 'data')
    return { ...toRealm(raw), keyVersion: num(raw, 'key_version') }
  }

  /** Turns values of one data type into tokens, one result per value. */
  async tokenise(options: TokeniseOptions): Promise<TokeniseResult> {
    const result = await this.#requester.json<unknown>({
      method: 'POST',
      path: `/api/v1/vault/tokenizer/realms/${encodeURIComponent(options.realmId)}/tokenise`,
      body: { data_type: options.dataType, values: options.values },
      signal: options.signal,
    })
    return toTokeniseResult(result.data, options.values.length)
  }

  /** Turns tokens back into their values, one result per token. */
  async reveal(options: RevealOptions): Promise<RevealResult> {
    const result = await this.#requester.json<unknown>({
      method: 'POST',
      path: `/api/v1/vault/tokenizer/realms/${encodeURIComponent(options.realmId)}/reveal`,
      body: {
        tokens: options.tokens,
        data_type: options.dataType,
        key_version: options.keyVersion,
      },
      signal: options.signal,
    })
    const raw = record(result.data, 'data')
    return { results: outcomes(raw, options.tokens.length, 'value') as RevealOutcome[] }
  }

  /** Moves tokens from this realm to another, one result per token. */
  async reTokenise(options: ReTokeniseOptions): Promise<TokeniseResult> {
    const result = await this.#requester.json<unknown>({
      method: 'POST',
      path: `/api/v1/vault/tokenizer/realms/${encodeURIComponent(options.realmId)}/retokenise`,
      body: {
        tokens: options.tokens,
        data_type: options.dataType,
        key_version: options.keyVersion,
        target_realm_id: options.targetRealmId,
      },
      signal: options.signal,
    })
    return toTokeniseResult(result.data, options.tokens.length)
  }

  /** Deletes tokens from a realm. A token the realm does not hold is not counted. */
  async deleteTokens(options: DeleteTokensOptions): Promise<DeletedTokens> {
    const result = await this.#requester.json<unknown>({
      method: 'POST',
      path: `/api/v1/vault/tokenizer/realms/${encodeURIComponent(options.realmId)}/tokens/delete`,
      body: { tokens: options.tokens },
      signal: options.signal,
    })
    return { deleted: num(record(result.data, 'data'), 'deleted') }
  }

  /** The workspace's lifetime tokenisation usage against its licensed limit. */
  async usage(options: TokenizerUsageOptions = {}): Promise<TokenizerUsage> {
    const result = await this.#requester.json<unknown>({
      method: 'GET',
      path: '/api/v1/vault/tokenizer/usage',
      signal: options.signal,
    })
    const raw = record(result.data, 'data')
    return { used: num(raw, 'used'), limit: nullableNum(raw, 'limit') }
  }
}

/** A number qshield always sends, where null means "none". */
function nullableNum(raw: Record<string, unknown>, field: string): number | null {
  return raw[field] === null ? null : num(raw, field)
}

function toRealm(value: unknown): TokenRealm {
  const raw = record(value, 'data')
  const description = optStr(raw, 'description')
  const keyVersion = raw['key_version'] === undefined ? undefined : num(raw, 'key_version')
  const dataTypes = array(raw['data_types'], 'data_types').map((entry) => {
    if (typeof entry !== 'string') notUnderstood('data_types')
    return entry
  })

  return {
    id: str(raw, 'id'),
    name: str(raw, 'name'),
    ...(description === undefined ? {} : { description }),
    method: str(raw, 'method'),
    dataTypes,
    svst: bool(raw, 'svst'),
    versioned: bool(raw, 'versioned'),
    fakeMarking: bool(raw, 'fake_marking'),
    acceptInvalid: bool(raw, 'accept_invalid'),
    status: str(raw, 'status'),
    expiryDays: nullableNum(raw, 'expiry_days'),
    tokenCap: nullableNum(raw, 'token_cap'),
    revealLimit: nullableNum(raw, 'reveal_limit'),
    tokenCount: num(raw, 'token_count'),
    ...(keyVersion === undefined ? {} : { keyVersion }),
    createdAt: date(raw, 'created_at'),
    updatedAt: date(raw, 'updated_at'),
  }
}

function toTokeniseResult(value: unknown, sent: number): TokeniseResult {
  const raw = record(value, 'data')
  const results = outcomes(raw, sent, 'token') as TokenOutcome[]
  if (raw['key_version'] === undefined) return { results }
  return { results, keyVersion: num(raw, 'key_version') }
}

/**
 * Reads the per-item results. A count that differs from what was sent is a
 * broken response: a caller pairs results with its items by position.
 */
function outcomes(
  raw: Record<string, unknown>,
  sent: number,
  field: 'token' | 'value',
): (TokenOutcome | RevealOutcome)[] {
  const items = array(raw['results'], 'results')
  if (items.length !== sent) notUnderstood('results')
  return items.map((entry) => {
    const item = record(entry, 'results')
    if (item['error'] !== undefined) {
      const error = record(item['error'], 'error')
      return {
        ok: false as const,
        error: {
          code: str(error, 'code'),
          message: str(error, 'message'),
          description: str(error, 'description'),
        },
      }
    }
    return field === 'token'
      ? { ok: true as const, token: str(item, 'token') }
      : { ok: true as const, value: str(item, 'value') }
  })
}

function notUnderstood(field: string): never {
  throw fromEntry(ProtocolError, ResponseNotUnderstood, { details: { field } })
}
