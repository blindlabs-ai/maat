#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

const akasha = require(path.join(rootDir, "maat-akasha.js"));
const { createAkashaHooks } = require(path.join(__dirname, "maat-akasha-react.js"));
const { createRealtimeClient } = require(path.join(__dirname, "maat-akasha-realtime.js"));
const { createEphemeralClient } = require(path.join(__dirname, "maat-akasha-upstash.js"));
const blindSdk = require(path.join(__dirname, "maat-akasha-blind.js"));

// 1. Static hygiene gate across all adapter files
const SINK_TOKENS = [
  "inner" + "HTML",
  "outer" + "HTML",
  "insertAdjacent" + "HTML",
  "document." + "write",
  "ev" + "al(",
  "new " + "Function",
  "on" + "click=",
  "on" + "load="
];

for (const file of ["maat-akasha-react.js", "maat-akasha-realtime.js", "maat-akasha-upstash.js", "maat-akasha-blind.js", "maat-akasha-core.js"]) {
  const fullPath = path.join(__dirname, file);
  const src = fs.readFileSync(fullPath, "utf8");
  assert.equal(/[^\x00-\x7F]/.test(src), false, file + " must be 100% 7-bit ASCII");
  for (const tok of SINK_TOKENS) {
    assert.equal(src.includes(tok), false, file + " must not contain " + tok);
  }
}

// 1b. Natural buzzword-free public SDK hygiene gate
const BANNED_BUZZWORDS = ["ontology", "platonic", "topos", "alethon", "transcendental"];
for (const rel of ["adapters/maat-akasha-blind.js", "adapters/maat-akasha-core.js", "maat-akasha.d.ts"]) {
  const txt = fs.readFileSync(path.join(rootDir, rel), "utf8").toLowerCase();
  assert.equal(/[^\x00-\x7F]/.test(txt), false, rel + " must be 100% 7-bit ASCII");
  for (const bw of BANNED_BUZZWORDS) {
    assert.equal(txt.includes(bw), false, rel + " must not expose internal buzzword: " + bw);
  }
}

// 2. React 18/19 useSyncExternalStore full-hook + minimal-mock tests
async function testReactAdapter() {
  const ak = akasha.create();
  let storeChangeCount = 0;
  const refs = [];
  const effects = [];
  const cleanups = [];

  function makeFullReactMock() {
    let refIdx = 0;
    return {
      beginRender() { refIdx = 0; },
      useRef(init) {
        if (!refs[refIdx]) refs[refIdx] = { current: init };
        return refs[refIdx++];
      },
      useCallback(fn) { return fn; },
      useEffect(fn) {
        effects.push(fn);
      },
      useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot) {
        assert.equal(typeof getServerSnapshot, "function", "SSR getServerSnapshot required");
        const snap1 = getSnapshot();
        const snap2 = getSnapshot();
        assert.deepEqual(snap1, snap2, "getSnapshot must be stable between updates");
        const unsub = subscribe(() => { storeChangeCount += 1; });
        cleanups.push(unsub);
        return snap1;
      }
    };
  }

  const ReactFull = makeFullReactMock();
  const hooks = createAkashaHooks(ReactFull, ak);

  // Signal test
  ReactFull.beginRender();
  const initialSig = hooks.useAkashaSignal("metrics:rps", 0);
  assert.equal(initialSig, 0);
  ak.setSignal("metrics:rps", 4200);
  assert.equal(storeChangeCount, 1);
  ReactFull.beginRender();
  assert.equal(hooks.useAkashaSignal("metrics:rps", 0), 4200);

  // Topic test
  ReactFull.beginRender();
  const initialTopic = hooks.useAkashaTopic("chat:general", "idle");
  assert.equal(initialTopic, "idle");
  ak.publish("chat:general", { user: "thoth", msg: "live" });
  assert.equal(storeChangeCount, 2);
  ReactFull.beginRender();
  assert.deepEqual(hooks.useAkashaTopic("chat:general", "idle"), { user: "thoth", msg: "live" });

  // Program test
  const progSpec = {
    init: () => ({ count: 10 }),
    update: (model, msg) => (msg.type === "INC" ? { count: model.count + (msg.payload || 1) } : model),
    subscriptions: { "tick:*": "INC" }
  };
  ReactFull.beginRender();
  const [m0, dispatch0] = hooks.useAkashaProgram(progSpec);
  assert.equal(m0.count, 10);
  const effectCleanup = effects[0]();
  dispatch0("INC", 5);
  assert.equal(storeChangeCount, 3);
  ReactFull.beginRender();
  const [m1] = hooks.useAkashaProgram(progSpec);
  assert.equal(m1.count, 15);
  assert.notEqual(m0.count, m1.count);

  // Cleanup all subscriptions and verify no further notifications
  while (cleanups.length) cleanups.pop()();
  effectCleanup();
  const beforeCleanupCount = storeChangeCount;
  ak.setSignal("metrics:rps", 9999);
  ak.publish("chat:general", "after-unmount");
  ak.publish("tick:1", 2);
  assert.equal(storeChangeCount, beforeCleanupCount, "unmount cleanup must stop notifications");

  // Minimal React mock (ONLY useSyncExternalStore)
  let minChanges = 0;
  let minUnsub = null;
  const hooksMin = createAkashaHooks({
    useSyncExternalStore(sub, getSnap, getServerSnap) {
      assert.equal(typeof getServerSnap, "function");
      minUnsub = sub(() => { minChanges += 1; });
      return getSnap();
    }
  }, akasha.create());
  assert.equal(hooksMin.useAkashaSignal("k", "fallback"), "fallback");
  hooksMin.setSignal("k", "updated");
  assert.equal(minChanges, 1);
  assert.equal(hooksMin.useAkashaSignal("k", "fallback"), "updated");
  minUnsub();
}

// 3. Pusher/Ably realtime adapter tests (E2EE + AGQL + adversarial fail-closed)
async function testRealtimeAdapter() {
  const ak = akasha.create();
  const errors = [];
  const relayed = [];

  const clientA = createRealtimeClient(ak, {
    secret: "room-secret-key-2026",
    onError: (err) => errors.push(err.message),
    transport: async (info) => relayed.push(info)
  });
  const clientB = createRealtimeClient(ak, {
    secret: "room-secret-key-2026",
    onError: (err) => errors.push(err.message)
  });
  const eavesdropperWrongKey = createRealtimeClient(ak, {
    secret: "wrong-secret-key",
    onError: (err) => errors.push("wrong:" + err.message)
  });

  const received = [];
  const wildcards = [];
  const wrongKeyReceived = [];

  const chB = clientB.subscribe("telemetry-room");
  chB.bind("frame", (data, meta) => received.push({ data, meta }));
  chB.bind("*", (data, meta) => wildcards.push(meta.event));

  const chWrong = eavesdropperWrongKey.subscribe("telemetry-room");
  chWrong.bind("frame", (data) => wrongKeyReceived.push(data));

  const largePayload = {
    rows: Array.from({ length: 40 }, (_, i) => ({
      node: "edge-eu-00000001",
      seq: i,
      pad: "                ",
      status: "nominal--------ok"
    }))
  };

  const res = await clientA.trigger("telemetry-room", "frame", largePayload);
  await new Promise((r) => setTimeout(r, 40));

  assert.equal(res.ok, true);
  assert.equal(res.stage.includes("aes-256-gcm"), true, "E2EE stage must include aes-256-gcm");
  assert.equal(res.wireBytes < res.rawBytes, true, "AGQL must compress repetitive telemetry");
  assert.equal(relayed.length, 1);
  assert.equal(received.length, 1);
  assert.deepEqual(received[0].data, largePayload);
  assert.equal(received[0].meta.channel, "telemetry-room");
  assert.equal(wildcards.length, 1);
  assert.equal(wrongKeyReceived.length, 0, "Wrong secret must never decrypt");
  assert.equal(errors.some((e) => e.startsWith("wrong:")), true, "Wrong secret must trigger fail-closed error");

  // Cross-channel replay knockout: publish clientA's wire bytes onto a different channel
  let crossErr = "";
  const chOther = createRealtimeClient(ak, {
    secret: "room-secret-key-2026",
    onError: (err) => { crossErr = err.message; }
  });
  const crossReceived = [];
  chOther.subscribe("other-room").bind("frame", (d) => crossReceived.push(d));
  ak.publish("rt:other-room", relayed[0].wire);
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(crossReceived.length, 0, "Cross-channel replay must fail AAD check");
  assert.notEqual(crossErr, "", "Cross-channel replay must emit error");

  // Unsubscribe must stop delivery
  chB.unsubscribe();
  await clientA.trigger("telemetry-room", "frame", { ping: 2 });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(received.length, 1);

  clientA.disconnect();
  clientB.disconnect();
  eavesdropperWrongKey.disconnect();
  chOther.disconnect();
}

// 4. Upstash / BlindCore Ephemeral HTTP adapter tests
async function testUpstashAdapter() {
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, method: init.method, headers: init.headers, body: init.body });
    if (url.endsWith("/api/v1/ephemeral/upstash")) {
      const cmd = JSON.parse(init.body);
      if (cmd[0] === "FAIL") {
        return { ok: false, status: 400, json: async () => ({ error: "bad_command" }) };
      }
      if (cmd[0] === "LOCK") {
        return { ok: true, status: 200, json: async () => ({ result: 7 }) };
      }
      return { ok: true, status: 200, json: async () => ({ result: cmd }) };
    }
    if (url.endsWith("/api/v1/script/eval")) {
      return { ok: true, status: 200, json: async () => ({ status: "ok", value: 99, emitted: ["done"], steps_used: 4 }) };
    }
    throw new Error("unexpected_url:" + url);
  };

  const client = createEphemeralClient({
    url: "https://api.blindlabs.ai/",
    token: "tok_test_123",
    fetch: mockFetch
  });

  const setRes = await client.set("sess:1", { user: "alice" }, { px: 5000, nx: true });
  assert.deepEqual(setRes, ["SET", "sess:1", '{"user":"alice"}', "PX", "5000", "NX"]);
  assert.deepEqual(await client.get("sess:1"), ["GET", "sess:1"]);
  assert.deepEqual(await client.del("k1", "k2"), ["DEL", "k1", "k2"]);
  assert.deepEqual(await client.incr("hits"), ["INCR", "hits"]);
  assert.deepEqual(await client.lpush("q:jobs", "j1", "j2"), ["LPUSH", "q:jobs", "j1", "j2"]);
  assert.deepEqual(await client.rpop("q:jobs"), ["RPOP", "q:jobs"]);
  assert.deepEqual(await client.zadd("lb", 42, "node-a"), ["ZADD", "lb", "42", "node-a"]);
  assert.deepEqual(await client.zadd("lb", { score: 99, member: "node-b" }), ["ZADD", "lb", "99", "node-b"]);

  const token = await client.lock("/cdc/locks/orders", "worker-1", 15000);
  assert.equal(token, 7);
  assert.deepEqual(await client.unlock("/cdc/locks/orders", "worker-1", token), ["UNLOCK", "/cdc/locks/orders", "worker-1", "7"]);

  const scriptOut = await client.evalScript('kv_set("k", "1"); return 99;');
  assert.equal(scriptOut.status, "ok");
  assert.equal(scriptOut.value, 99);

  await assert.rejects(() => client.command(["FAIL"]), /bad_command/);
  assert.equal(calls[0].url, "https://api.blindlabs.ai/api/v1/ephemeral/upstash");
  assert.equal(calls[0].headers.Authorization, "Bearer tok_test_123");
}

// 5. Blind Encrypted SQL & Sealed RPC adapter tests (MAAT_BLIND_SQL_V1)
async function testBlindAdapter() {
  const ak = akasha.create();
  const subtle = globalThis.crypto.subtle;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  // 5a. BlindCore BJNB0001 containment token & path token determinism + counterfactual separation
  const vkA = await blindSdk.deriveVaultKeys("alice-vault-secret-01", "ns-a");
  const vkB = await blindSdk.deriveVaultKeys("bob-vault-secret-02", "ns-a");
  const tokA1 = await blindSdk.deriveContainmentTokenHex(vkA.tokKey, "/terms", "qdrant", true);
  const tokA2 = await blindSdk.deriveContainmentTokenHex(vkA.tokKey, "/terms", "qdrant", true);
  const tokB = await blindSdk.deriveContainmentTokenHex(vkB.tokKey, "/terms", "qdrant", true);
  assert.equal(tokA1.length, 64);
  assert.equal(tokA1, tokA2, "containment tokens must be deterministic for same key");
  assert.notEqual(tokA1, tokB, "distinct vault keys must yield distinct blind tokens");
  const ptok = await blindSdk.derivePathTokenHex(vkA.pathKey, "/amount_cents");
  assert.equal(ptok.length, 64);

  // 5b. Zero-Key BlindJSONB doc sealing + wrong-key + tampered-AAD knockouts
  const sealedDoc = await blindSdk.sealZeroKeyDoc(
    vkA,
    "personal_kb",
    "doc-1",
    { title: "Qdrant Architecture", content: "Vector search latency target is 2ms.", tags: ["qdrant", "perf"] },
    "benchmark",
    ak
  );
  assert.equal(sealedDoc.sealed_blob_b64.includes("Qdrant"), false, "sealed blob must contain 0 plaintext");
  assert.ok(sealedDoc.tok_slots_hex.includes(tokA1), "shredded terms must include blind token for qdrant");
  const openedDoc = await blindSdk.unsealZeroKeyDoc(vkA, "personal_kb", sealedDoc, ak);
  assert.equal(openedDoc.title, "Qdrant Architecture");
  assert.equal(openedDoc.content, "Vector search latency target is 2ms.");
  await assert.rejects(() => blindSdk.unsealZeroKeyDoc(vkB, "personal_kb", sealedDoc, ak));
  await assert.rejects(() => blindSdk.unsealZeroKeyDoc(vkA, "wrong_table", sealedDoc, ak));

  // 5c. Bidirectional MAAT_BLIND_SQL_V1 sealed request/response + caller-only decryption knockout
  const serverKp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const srvPubRaw = await subtle.exportKey("jwk", serverKp.publicKey);
  const srvPubJwk = { kty: "EC", crv: "P-256", x: srvPubRaw.x, y: srvPubRaw.y };
  const serverKeyId = "srv0123456789abc";
  const wireTraffic = [];
  const memDocs = new Map();

  async function mockServerHandle(wireReq) {
    assert.equal(wireReq.protocol, blindSdk.PROTOCOL);
    assert.equal(Object.prototype.hasOwnProperty.call(wireReq, "prompt"), false, "wire request must have 0 plaintext prompt");
    const cPub = await subtle.importKey("jwk", wireReq.client_pub_jwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const sharedX = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: cPub }, serverKp.privateKey, 256));
    const nonceReq = new Uint8Array(Buffer.from(wireReq.nonce_req_b64, "base64"));
    const frame = blindSdk.unpackAgqlE2ee(new Uint8Array(Buffer.from(wireReq.envelope_b64, "base64")), ak);
    const ct = frame.payload.subarray(16, frame.payload.length - 32);
    const tag = frame.payload.subarray(frame.payload.length - 32);
    const reqOkm = await blindSdk.hkdfSha256(sharedX, nonceReq, enc.encode("MAAT-BLIND-SQL-REQ-V1:" + serverKeyId), 64);
    const cThumb = blindSdk.jwkThumbprint(wireReq.client_pub_jwk);
    const aadReq = enc.encode(blindSdk.PROTOCOL + "|REQ|" + serverKeyId + "|" + cThumb);
    const macK = await subtle.importKey("raw", reqOkm.subarray(32, 64), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const expTag = new Uint8Array(await subtle.sign("HMAC", macK, Buffer.concat([nonceReq, aadReq, ct])));
    assert.deepEqual(Buffer.from(tag), Buffer.from(expTag), "request HMAC must verify");
    const reqObj = JSON.parse(dec.decode(await blindSdk.sha256CtrXor(reqOkm.subarray(0, 32), nonceReq, ct)));

    let respObj;
    if (reqObj.op === "BLIND_JSONB_UPSERT") {
      memDocs.set(reqObj.doc_id_tok_hex, reqObj);
      respObj = { ok: true, op: "BLIND_JSONB_UPSERT", stored: true, doc_id_tok_hex: reqObj.doc_id_tok_hex };
    } else if (reqObj.op === "BLIND_AGENT_ASK") {
      const matched = [];
      for (const d of memDocs.values()) {
        if ((reqObj.blind_tokens_hex || []).some((t) => (d.tok_slots_hex || []).includes(t))) matched.push(d);
      }
      respObj = { ok: true, answer: "Encrypted answer: Rayleigh scattering sky gray", blind_kb_blobs: matched };
    } else {
      respObj = { ok: true, echo_op: reqObj.op };
    }

    const nonceRes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(nonceRes);
    const resOkm = await blindSdk.hkdfSha256(sharedX, Buffer.concat([nonceReq, nonceRes]), enc.encode("MAAT-BLIND-SQL-RES-V1:" + serverKeyId), 64);
    const resPt = enc.encode(JSON.stringify(respObj));
    const resCt = await blindSdk.sha256CtrXor(resOkm.subarray(0, 32), nonceRes, resPt);
    const aadRes = enc.encode(blindSdk.PROTOCOL + "|RES|" + serverKeyId + "|" + cThumb);
    const resMacK = await subtle.importKey("raw", resOkm.subarray(32, 64), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const resTag = new Uint8Array(await subtle.sign("HMAC", resMacK, Buffer.concat([nonceRes, aadRes, resCt])));
    const resFrame = blindSdk.packAgqlE2ee(resPt.length, Buffer.concat([nonceRes, resCt, resTag]));
    const receipt = Buffer.from(await subtle.digest("SHA-256", Buffer.concat([enc.encode("MAAT-BLIND-RECEIPT-V1:" + serverKeyId), nonceReq, nonceRes, resFrame]))).toString("hex");
    return {
      ok: true,
      protocol: blindSdk.PROTOCOL,
      key_id: serverKeyId,
      nonce_res_b64: Buffer.from(nonceRes).toString("base64"),
      response_envelope_b64: Buffer.from(resFrame).toString("base64"),
      receipt_sha256: receipt
    };
  }

  const mockFetch = async (url, init) => {
    if (url.endsWith("/pubkey")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, protocol: blindSdk.PROTOCOL, key_id: serverKeyId, server_ecdh_jwk: srvPubJwk }) };
    }
    if (url.endsWith("/query")) {
      const reqJson = JSON.parse(init.body);
      const resJson = await mockServerHandle(reqJson);
      wireTraffic.push({ reqText: init.body, resText: JSON.stringify(resJson), resObj: resJson });
      return { ok: true, status: 200, json: async () => resJson };
    }
    throw new Error("unexpected_url:" + url);
  };

  const client = blindSdk.createBlindClient(ak, {
    url: "https://example.test/api/blind",
    vaultSecret: "alice-vault-secret-01",
    vaultNamespace: "ns-a",
    fetch: mockFetch
  });

  const upRes = await client.upsertZeroKeyDoc("personal_kb", "doc-1", {
    title: "Qdrant Architecture",
    content: "Target 2ms vector query latency",
    tags: ["qdrant"]
  });
  assert.equal(upRes.ok, true);
  assert.equal(upRes.stored, true);

  const ask1 = await client.askEncrypted("Explain qdrant sky scattering");
  const ask2 = await client.askEncrypted("Explain qdrant sky scattering");
  assert.equal(ask1.ok, true);
  assert.ok(ask1.answer.includes("Rayleigh"));
  assert.equal(ask1.decrypted_blind_kb.length, 1);
  assert.equal(ask1.decrypted_blind_kb[0].title, "Qdrant Architecture");
  assert.equal(wireTraffic[1].reqText.includes("qdrant"), false, "wire request must hide prompt plaintext");
  assert.equal(wireTraffic[1].resText.includes("Rayleigh"), false, "wire response must hide answer plaintext");
  assert.notEqual(wireTraffic[1].reqText, wireTraffic[2].reqText, "repeated prompts must produce distinct IND-CPA ciphertexts");

  // Wrong-key & tamper counterfactual knockouts on unsealResponse
  const pubInfo = await client.fetchPubkey();
  const sealedOther = await client.sealRequest({ op: "PING" }, pubInfo);
  await assert.rejects(() => client.unsealResponse(wireTraffic[1].resObj, sealedOther.state), /receipt_mismatch|mac_verification_failed/);
  const tampered = Object.assign({}, wireTraffic[1].resObj, { receipt_sha256: "0".repeat(64) });
  await assert.rejects(() => client.unsealResponse(tampered, sealedOther.state), /blind_receipt_mismatch/);
}

// 6. Core Data, Crypto, HTTP 402, Contract & Unified ESM tests
async function testCoreAndUnifiedEsm() {
  const esm = await import(path.join(rootDir, "maat-akasha.mjs"));
  const contract = esm.defineContract({
    tokens: { apiKey: { prefix: "key_", minLength: 10, maxLength: 64 } },
    messages: ["SYNC", "SAVE"],
    writers: { "#rows": "tableView" },
    e2eeRequired: true
  });
  assert.equal(contract.validateToken("apiKey", "key_abcdef1234"), true);
  assert.equal(contract.validateToken("apiKey", "bad_abcdef1234"), false);
  assert.equal(contract.hasMessage("SYNC"), true);
  assert.equal(contract.hasMessage("EVIL"), false);
  assert.throws(() => contract.assertWriter("#rows", "otherView"), /slot_writer_conflict/);

  const k = esm.Crypto.generateAesKey();
  const env = await esm.Crypto.encryptAesGcm("akasha core crypto", k, { pad: true });
  const dec = await esm.Crypto.decryptAesGcm(env, k);
  assert.equal(new TextDecoder().decode(dec), "akasha core crypto");

  let tries = 0;
  const mockFetch = async (_u, init) => {
    tries += 1;
    if (tries === 1) {
      return {
        ok: false,
        status: 402,
        headers: new Map([["content-type", "application/json"], ["payment-required", "x402"]]),
        json: async () => ({ x402Version: 2 })
      };
    }
    return {
      ok: true,
      status: 200,
      headers: new Map([["content-type", "application/json"]]),
      json: async () => ({ ok: true, paid: init.headers["PAYMENT-SIGNATURE"] })
    };
  };
  const dc = esm.createDataClient({
    baseUrl: "https://api.example.test",
    fetch: mockFetch,
    onPaymentRequired: async (ch) => {
      assert.ok(ch.protocols.includes("x402"));
      return { "PAYMENT-SIGNATURE": "sig_ok" };
    }
  });
  const res = await dc.queryBlindJsonb({ table: "t1", op: "CONTAINS" });
  assert.equal(res.paid, "sig_ok");

  // 6b. Optional zero-rans WASM linking & counterfactual disable test
  const wasmPath = path.join(rootDir, "zero_rans_bytes.wasm");
  if (fs.existsSync(wasmPath)) {
    const wasmBytes = fs.readFileSync(wasmPath);
    const sampleSdp = ("v=0\r\no=- 12345 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n" +
      "a=rtpmap:111 opus/48000/2\r\na=fmtp:111 minptime=10;useinbandfec=1\r\n").repeat(12);
    esm.configureZrans({ enabled: false, bytes: null });
    const offRes = await esm.akasha.compressWithZrans(sampleSdp);
    assert.equal(offRes.stage, "agql-classical");

    const loaded = await esm.loadZrans({ enabled: true, bytes: wasmBytes });
    assert.equal(loaded, true, "zero_rans_bytes.wasm must instantiate cleanly");
    assert.equal(esm.getZransStatus().loaded, true);
    const onRes = await esm.akasha.compressWithZrans(sampleSdp);
    assert.equal(onRes.stage, "agql+zero-rans-wasm");
    assert.ok(onRes.wire.length < sampleSdp.length, "zero-rans WASM must shrink repetitive SDP payload");
    const restored = await esm.akasha.decompressWithZrans(onRes.wire);
    assert.equal(new TextDecoder().decode(restored.payload), sampleSdp);
    esm.configureZrans({ enabled: true, bytes: null });
  }
}

async function testSingletonDoubleLoadIdempotence() {
  const maatMinSrc = fs.readFileSync(path.join(rootDir, "maat.min.js"), "utf8");
  const minSrc = fs.readFileSync(path.join(rootDir, "maat-akasha.min.js"), "utf8");
  const fullSrc = fs.readFileSync(path.join(rootDir, "maat-akasha.js"), "utf8");

  // 1. Reverse load order: Akasha BEFORE maat.min.js, then duplicate full maat-akasha.js
  for (const order of [["min", "maat", "full"], ["maat", "min", "full"]]) {
    const sandbox = { console, setTimeout, clearTimeout, URL, TextEncoder, TextDecoder };
    sandbox.window = sandbox;
    sandbox.self = sandbox;
    sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);

    let firstBus = null;
    const received = [];
    let unsub = null;

    for (const step of order) {
      if (step === "maat") {
        vm.runInContext(maatMinSrc, ctx, { filename: "maat.min.js" });
      } else if (step === "min") {
        vm.runInContext(minSrc, ctx, { filename: "maat-akasha.min.js" });
      } else {
        vm.runInContext(fullSrc, ctx, { filename: "maat-akasha.js" });
      }
      if (!firstBus && sandbox.Maat && sandbox.Maat.akasha) {
        firstBus = sandbox.Maat.akasha;
        unsub = firstBus.subscribe("meet:signal:room1", (ev, raw) => received.push({ ev, raw }), { local: true });
      }
    }

    assert.equal(typeof firstBus, "object", "Akasha singleton must initialize for order " + order.join(">"));
    assert.equal(sandbox.Maat.akasha, firstBus, "window.Maat.akasha must survive load order " + order.join(">"));
    assert.equal(sandbox.Akasha, firstBus, "window.Akasha must stay aliased for order " + order.join(">"));

    // Transparent prototype-backed envelope works on frozen payload even with colliding 'topic' key
    const frozenPayload = Object.freeze({ kind: "offer", seq: 1, topic: "inner-topic" });
    sandbox.Maat.akasha.publish("meet:signal:room1", frozenPayload, { local: true });
    assert.equal(received.length, 1, "pre-existing subscriber must fire after order " + order.join(">"));
    const { ev, raw } = received[0];
    assert.equal(ev.topic, "meet:signal:room1");
    assert.equal(ev.fromBus, false);
    assert.equal(ev.payload, frozenPayload);
    assert.equal(raw, frozenPayload);
    assert.equal(ev.kind, "offer", "direct field read ev.kind must work implicitly without unwrapping");
    assert.equal(ev.payload.kind, "offer", "explicit ev.payload.kind must remain backward-compatible");
    assert.equal(ev.payload.topic, "inner-topic", "inner payload.topic must remain intact");
    assert.deepEqual(Object.keys(ev), ["topic", "payload", "fromBus"], "enumerable envelope keys stay clean");

    // Counterfactual knockout: unsubscribing stops delivery
    unsub();
    sandbox.Maat.akasha.publish("meet:signal:room1", { kind: "answer", seq: 2 }, { local: true });
    assert.equal(received.length, 1, "unsubscribed handler must not fire");
  }

  // 2. Unified ESM + CJS singleton identity
  const esm = await import(pathToFileURL(path.join(rootDir, "maat-akasha.mjs")).href);
  assert.equal(esm.akasha, akasha, "ESM maat-akasha.mjs and CJS maat-akasha.js must share one global singleton");
}

await testReactAdapter();
await testRealtimeAdapter();
await testUpstashAdapter();
await testBlindAdapter();
await testCoreAndUnifiedEsm();
await testSingletonDoubleLoadIdempotence();
console.log("ALL_AKASHA_ADAPTER_TESTS_PASS");
