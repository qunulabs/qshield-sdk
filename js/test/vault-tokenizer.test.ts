/**
 * The Data Tokenizer: client.vault.tokenizer. Pinned here: the wire shape of
 * every call, a refused item kept on its own result rather than thrown, the
 * confirm refusal's count readable from the failure, and a null limit kept null.
 */

import assert from 'node:assert/strict'
import test from 'node:test'

import { clientWith } from '../src/client.js'
import {
  ConflictError,
  NotFoundError,
  NotLicensedError,
  ProtocolError,
  QShieldError,
} from '../src/index.js'
import {
  CREDENTIAL,
  created,
  fail,
  noContent,
  ok,
  startStub,
  token,
  type Stub,
} from './support/stub.js'

const TOKEN = '/api/v1/auth/token'
const REALMS = '/api/v1/vault/tokenizer/realms'
const REALM_ID = '6f1c2b3a-0000-4000-8000-000000000001'
const TARGET_ID = '6f1c2b3a-0000-4000-8000-000000000002'

function clientFor(stub: Stub) {
  return clientWith({ baseUrl: stub.baseUrl, ...CREDENTIAL }, {})
}

function withToken(respond: Parameters<typeof startStub>[0]): Parameters<typeof startStub>[0] {
  return (req, res, index) => {
    if (req.path === TOKEN) return token(res, 'tok-1')
    return respond(req, res, index)
  }
}

function calls(stub: Stub) {
  return stub.requests.filter((r) => r.path !== TOKEN)
}

function sentBody(stub: Stub, n = 0): Record<string, unknown> {
  return JSON.parse(calls(stub)[n]?.body || '{}') as Record<string, unknown>
}

/** A realm as qshield reports one. `extra` overrides or adds fields. */
function realmBody(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: REALM_ID,
    name: 'cards',
    description: 'card numbers',
    method: 'stored',
    data_types: ['pan', 'aadhaar'],
    svst: true,
    versioned: false,
    fake_marking: false,
    accept_invalid: true,
    status: 'enabled',
    expiry_days: 30,
    token_cap: null,
    reveal_limit: 100,
    token_count: 7,
    created_at: '2026-11-01T09:00:00Z',
    updated_at: '2026-11-02T09:00:00Z',
    ...extra,
  }
}

const ITEM_ERROR = {
  code: 'EVT-042',
  message: 'This value does not have the shape of its data type.',
  description: 'The value does not match the data type format.',
}

test('listing reads every realm, keeping a null limit null and a set one as a number', async () => {
  const stub = await startStub(
    withToken((_req, res) => ok(res, [realmBody(), realmBody({ description: '' })])),
  )
  try {
    const realms = await clientFor(stub).vault.tokenizer.list()
    assert.equal(realms.length, 2)
    const [first, second] = realms
    assert.equal(first?.id, REALM_ID)
    assert.equal(first?.description, 'card numbers')
    assert.equal('description' in (second as object), false)
    assert.deepEqual(first?.dataTypes, ['pan', 'aadhaar'])
    assert.equal(first?.acceptInvalid, true)
    assert.equal(first?.fakeMarking, false)
    assert.equal(first?.tokenCap, null)
    assert.equal(first?.expiryDays, 30)
    assert.equal(first?.revealLimit, 100)
    assert.equal(first?.tokenCount, 7)
    assert.deepEqual(first?.createdAt, new Date('2026-11-01T09:00:00Z'))
    assert.equal(calls(stub)[0]?.method, 'GET')
    assert.equal(calls(stub)[0]?.path, REALMS)
  } finally {
    await stub.close()
  }
})

test('a realm missing a limit field is a broken response, not a realm with no limit', async () => {
  const body = realmBody()
  delete body['token_cap']
  const stub = await startStub(withToken((_req, res) => ok(res, body)))
  try {
    await assert.rejects(clientFor(stub).vault.tokenizer.get({ realmId: REALM_ID }), ProtocolError)
  } finally {
    await stub.close()
  }
})

test('a realm reads its current key version when sent, and leaves it out when not', async () => {
  const stub = await startStub(
    withToken((req, res) =>
      req.path === REALMS ? ok(res, [realmBody()]) : ok(res, realmBody({ key_version: 3 })),
    ),
  )
  try {
    const realm = await clientFor(stub).vault.tokenizer.get({ realmId: REALM_ID })
    assert.equal(realm.keyVersion, 3)
    const [listed] = await clientFor(stub).vault.tokenizer.list()
    assert.ok(listed !== undefined)
    assert.equal('keyVersion' in listed, false)
  } finally {
    await stub.close()
  }
})

test('a realm whose key version is not a number is a broken response', async () => {
  const stub = await startStub(withToken((_req, res) => ok(res, realmBody({ key_version: '3' }))))
  try {
    await assert.rejects(clientFor(stub).vault.tokenizer.get({ realmId: REALM_ID }), ProtocolError)
  } finally {
    await stub.close()
  }
})

test('creating sends snake_case fields and leaves out the settings not given', async () => {
  const stub = await startStub(withToken((_req, res) => created(res, realmBody())))
  try {
    const realm = await clientFor(stub).vault.tokenizer.create({
      name: 'cards',
      method: 'stored',
      dataTypes: ['pan'],
      svst: true,
      acceptInvalid: false,
      expiryDays: 30,
      revealLimit: 100,
    })
    assert.equal(realm.name, 'cards')
    assert.equal(calls(stub)[0]?.method, 'POST')
    assert.equal(calls(stub)[0]?.path, REALMS)
    assert.deepEqual(sentBody(stub), {
      name: 'cards',
      method: 'stored',
      data_types: ['pan'],
      svst: true,
      accept_invalid: false,
      expiry_days: 30,
      reveal_limit: 100,
    })
  } finally {
    await stub.close()
  }
})

test('a realm id with awkward characters is escaped into every path', async () => {
  const stub = await startStub(withToken((_req, res) => ok(res, realmBody())))
  try {
    const tokenizer = clientFor(stub).vault.tokenizer
    await tokenizer.get({ realmId: 'a b/c' })
    await tokenizer.disable({ realmId: '../usage' })
    assert.equal(calls(stub)[0]?.path, `${REALMS}/a%20b%2Fc`)
    assert.equal(calls(stub)[1]?.path, `${REALMS}/..%2Fusage/disable`)
  } finally {
    await stub.close()
  }
})

test('updating keeps a limit left out, clears one given as null, and sends confirm', async () => {
  const stub = await startStub(withToken((_req, res) => ok(res, realmBody({ token_cap: null }))))
  try {
    await clientFor(stub).vault.tokenizer.update({
      realmId: REALM_ID,
      name: 'cards',
      tokenCap: null,
      expiryDays: 10,
      confirm: true,
    })
    assert.equal(calls(stub)[0]?.method, 'PUT')
    assert.equal(calls(stub)[0]?.path, `${REALMS}/${REALM_ID}`)
    const body = sentBody(stub)
    assert.deepEqual(body, { name: 'cards', token_cap: null, expiry_days: 10, confirm: true })
    assert.equal('reveal_limit' in body, false)
    assert.equal('description' in body, false)
  } finally {
    await stub.close()
  }
})

test('an update that would expire tokens is a conflict whose count can be read', async () => {
  const stub = await startStub(
    withToken((_req, res) =>
      fail(res, 409, {
        code: 'EVT-048',
        message: 'confirm',
        description: 'confirm',
        details: { tokens_to_expire: '9007199254740993' },
      }),
    ),
  )
  try {
    await assert.rejects(
      clientFor(stub).vault.tokenizer.update({ realmId: REALM_ID, name: 'cards', expiryDays: 1 }),
      (error: unknown) => {
        assert.ok(error instanceof ConflictError)
        assert.equal(error.code, 'EVT-048')
        assert.equal(BigInt(error.details['tokens_to_expire'] ?? ''), 9007199254740993n)
        return true
      },
    )
    assert.equal('confirm' in sentBody(stub), false)
  } finally {
    await stub.close()
  }
})

test('enabling sends no body unless confirm is given, and its refusal carries the count', async () => {
  const stub = await startStub(
    withToken((_req, res, index) => {
      if (index === 1)
        return fail(res, 409, { code: 'EVT-048', details: { tokens_to_expire: '3' } })
      ok(res, realmBody())
    }),
  )
  try {
    const tokenizer = clientFor(stub).vault.tokenizer
    await assert.rejects(tokenizer.enable({ realmId: REALM_ID }), (error: unknown) => {
      assert.ok(error instanceof ConflictError)
      assert.equal(error.details['tokens_to_expire'], '3')
      return true
    })
    const realm = await tokenizer.enable({ realmId: REALM_ID, confirm: true })
    assert.equal(realm.status, 'enabled')
    assert.equal(calls(stub)[0]?.path, `${REALMS}/${REALM_ID}/enable`)
    assert.equal(calls(stub)[0]?.body, '')
    assert.deepEqual(sentBody(stub, 1), { confirm: true })
  } finally {
    await stub.close()
  }
})

test('disabling and rotating are bodiless posts, and rotating answers the new key version', async () => {
  const stub = await startStub(
    withToken((req, res) => {
      if (req.path.endsWith('/rotate'))
        return ok(res, { ...realmBody({ versioned: true }), key_version: 3 })
      ok(res, realmBody({ status: 'disabled' }))
    }),
  )
  try {
    const tokenizer = clientFor(stub).vault.tokenizer
    const disabled = await tokenizer.disable({ realmId: REALM_ID })
    assert.equal(disabled.status, 'disabled')
    const rotated = await tokenizer.rotateKey({ realmId: REALM_ID })
    assert.equal(rotated.keyVersion, 3)
    assert.equal(rotated.versioned, true)
    assert.equal(calls(stub)[0]?.method, 'POST')
    assert.equal(calls(stub)[0]?.path, `${REALMS}/${REALM_ID}/disable`)
    assert.equal(calls(stub)[0]?.body, '')
    assert.equal(calls(stub)[1]?.path, `${REALMS}/${REALM_ID}/rotate`)
    assert.equal(calls(stub)[1]?.body, '')
  } finally {
    await stub.close()
  }
})

test('deleting a realm answers nothing, and a missing realm is not found', async () => {
  const stub = await startStub(
    withToken((_req, res, index) => {
      if (index === 1) return noContent(res)
      fail(res, 404, { code: 'EVT-037', message: 'no such realm' })
    }),
  )
  try {
    const tokenizer = clientFor(stub).vault.tokenizer
    assert.equal(await tokenizer.delete({ realmId: REALM_ID }), undefined)
    assert.equal(calls(stub)[0]?.method, 'DELETE')
    assert.equal(calls(stub)[0]?.path, `${REALMS}/${REALM_ID}`)
    await assert.rejects(tokenizer.delete({ realmId: REALM_ID }), NotFoundError)
  } finally {
    await stub.close()
  }
})

test('tokenising keeps a refused value on its own result and returns the key version', async () => {
  const stub = await startStub(
    withToken((_req, res) =>
      ok(res, {
        results: [{ token: 'tok-a' }, { error: ITEM_ERROR }, { token: 'tok-c' }],
        key_version: 2,
      }),
    ),
  )
  try {
    const answer = await clientFor(stub).vault.tokenizer.tokenise({
      realmId: REALM_ID,
      dataType: 'pan',
      values: ['ABCPE1234F', 'bad', 'ABCPE1234G'],
    })
    assert.deepEqual(answer.results, [
      { ok: true, token: 'tok-a' },
      { ok: false, error: ITEM_ERROR },
      { ok: true, token: 'tok-c' },
    ])
    assert.equal(answer.keyVersion, 2)
    assert.equal(calls(stub)[0]?.path, `${REALMS}/${REALM_ID}/tokenise`)
    assert.deepEqual(sentBody(stub), {
      data_type: 'pan',
      values: ['ABCPE1234F', 'bad', 'ABCPE1234G'],
    })
  } finally {
    await stub.close()
  }
})

test('a realm that is not versioned answers no key version', async () => {
  const stub = await startStub(withToken((_req, res) => ok(res, { results: [{ token: 'tok-a' }] })))
  try {
    const answer = await clientFor(stub).vault.tokenizer.tokenise({
      realmId: REALM_ID,
      dataType: 'pan',
      values: ['x'],
    })
    assert.equal('keyVersion' in answer, false)
  } finally {
    await stub.close()
  }
})

test('a result count that differs from the items sent is a broken response', async () => {
  const stub = await startStub(withToken((_req, res) => ok(res, { results: [{ token: 'tok-a' }] })))
  try {
    await assert.rejects(
      clientFor(stub).vault.tokenizer.tokenise({
        realmId: REALM_ID,
        dataType: 'pan',
        values: ['a', 'b'],
      }),
      ProtocolError,
    )
  } finally {
    await stub.close()
  }
})

test('a result with neither an outcome nor an error is a broken response', async () => {
  const stub = await startStub(withToken((_req, res) => ok(res, { results: [{}] })))
  try {
    await assert.rejects(
      clientFor(stub).vault.tokenizer.reveal({ realmId: REALM_ID, tokens: ['tok-a'] }),
      ProtocolError,
    )
  } finally {
    await stub.close()
  }
})

test('revealing leaves out the data type and key version when not given, and keeps item errors', async () => {
  const notFound = { code: 'EVT-045', message: 'no such token', description: 'not held' }
  const stub = await startStub(
    withToken((_req, res) => ok(res, { results: [{ value: 'ABCPE1234F' }, { error: notFound }] })),
  )
  try {
    const tokenizer = clientFor(stub).vault.tokenizer
    const answer = await tokenizer.reveal({ realmId: REALM_ID, tokens: ['tok-a', 'tok-x'] })
    assert.deepEqual(answer.results, [
      { ok: true, value: 'ABCPE1234F' },
      { ok: false, error: notFound },
    ])
    assert.equal(calls(stub)[0]?.path, `${REALMS}/${REALM_ID}/reveal`)
    assert.deepEqual(sentBody(stub), { tokens: ['tok-a', 'tok-x'] })

    await tokenizer.reveal({
      realmId: REALM_ID,
      tokens: ['tok-a', 'tok-x'],
      dataType: 'pan',
      keyVersion: 2,
    })
    assert.deepEqual(sentBody(stub, 1), {
      tokens: ['tok-a', 'tok-x'],
      data_type: 'pan',
      key_version: 2,
    })
  } finally {
    await stub.close()
  }
})

test('re-tokenising names the target realm and answers tokens per item', async () => {
  const stub = await startStub(
    withToken((_req, res) =>
      ok(res, { results: [{ token: 'tok-new' }, { error: ITEM_ERROR }], key_version: 1 }),
    ),
  )
  try {
    const answer = await clientFor(stub).vault.tokenizer.reTokenise({
      realmId: REALM_ID,
      targetRealmId: TARGET_ID,
      tokens: ['tok-a', 'tok-b'],
      dataType: 'pan',
      keyVersion: 4,
    })
    assert.equal(answer.results[0]?.ok, true)
    assert.equal(answer.results[1]?.ok, false)
    assert.equal(answer.keyVersion, 1)
    assert.equal(calls(stub)[0]?.path, `${REALMS}/${REALM_ID}/retokenise`)
    assert.deepEqual(sentBody(stub), {
      tokens: ['tok-a', 'tok-b'],
      data_type: 'pan',
      key_version: 4,
      target_realm_id: TARGET_ID,
    })
  } finally {
    await stub.close()
  }
})

test('deleting tokens is a post that answers how many were deleted', async () => {
  const stub = await startStub(withToken((_req, res) => ok(res, { deleted: 1 })))
  try {
    const answer = await clientFor(stub).vault.tokenizer.deleteTokens({
      realmId: REALM_ID,
      tokens: ['tok-a', 'tok-x'],
    })
    assert.deepEqual(answer, { deleted: 1 })
    assert.equal(calls(stub)[0]?.method, 'POST')
    assert.equal(calls(stub)[0]?.path, `${REALMS}/${REALM_ID}/tokens/delete`)
    assert.deepEqual(sentBody(stub), { tokens: ['tok-a', 'tok-x'] })
  } finally {
    await stub.close()
  }
})

test('usage keeps a null limit null and reads a set one', async () => {
  const stub = await startStub(
    withToken((_req, res, index) =>
      ok(res, index === 1 ? { used: 12, limit: null } : { used: 12, limit: 500 }),
    ),
  )
  try {
    const tokenizer = clientFor(stub).vault.tokenizer
    assert.deepEqual(await tokenizer.usage(), { used: 12, limit: null })
    assert.deepEqual(await tokenizer.usage(), { used: 12, limit: 500 })
    assert.equal(calls(stub)[0]?.method, 'GET')
    assert.equal(calls(stub)[0]?.path, '/api/v1/vault/tokenizer/usage')
  } finally {
    await stub.close()
  }
})

test('the lifetime usage limit is a licensing refusal, not a permission one', async () => {
  const stub = await startStub(
    withToken((_req, res) =>
      fail(res, 403, {
        code: 'EVT-041',
        message: 'limit',
        details: { reason: 'feature_limit_reached' },
      }),
    ),
  )
  try {
    await assert.rejects(
      clientFor(stub).vault.tokenizer.tokenise({
        realmId: REALM_ID,
        dataType: 'pan',
        values: ['x'],
      }),
      (error: unknown) => error instanceof NotLicensedError && error instanceof QShieldError,
    )
  } finally {
    await stub.close()
  }
})
