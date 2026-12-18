#!/usr/bin/env python3
"""Deterministic zero-dep ES Module bundler for the Maat Akasha SDK.

Reads canonical UMD modules (maat-akasha.js + adapters/maat-akasha-*.js) and
emits a single self-contained ES Module (maat-akasha.mjs) usable directly in
Browsers, React/Next.js, Vite, Cloudflare Workers, Deno, and Node.js 22+.
Pure 7-bit ASCII, zero external dependencies.
"""
from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

MODULES = [
    ("_akasha", ROOT / "maat-akasha.js"),
    ("_blind", ROOT / "adapters" / "maat-akasha-blind.js"),
    ("_core", ROOT / "adapters" / "maat-akasha-core.js"),
    ("_react", ROOT / "adapters" / "maat-akasha-react.js"),
    ("_realtime", ROOT / "adapters" / "maat-akasha-realtime.js"),
    ("_upstash", ROOT / "adapters" / "maat-akasha-upstash.js"),
]


def build() -> pathlib.Path:
    parts = [
        "// Maat Akasha Unified ES Module SDK (Zero Dependencies, Pure 7-bit ASCII)",
        "// Generated deterministically from maat-akasha.js + adapters/maat-akasha-*.js.",
        "const _maatRoot = typeof window !== \"undefined\" ? window : (typeof globalThis !== \"undefined\" ? globalThis : { Maat: {} });",
        "if (!_maatRoot.Maat) _maatRoot.Maat = {};",
        "",
    ]
    for var_name, path in MODULES:
        src = path.read_text(encoding="utf-8")
        if not src.isascii():
            raise ValueError(f"non-ASCII bytes in {path}")
        parts.append(f"const {var_name} = (() => {{")
        parts.append("  const module = { exports: {} };")
        parts.append("  const exports = module.exports;")
        parts.append("  const window = _maatRoot;")
        parts.append(src)
        parts.append("  return module.exports;")
        parts.append("})();")
        if var_name == "_akasha":
            parts.append("if (!_maatRoot.Maat.akasha) _maatRoot.Maat.akasha = _akasha;")
            parts.append("if (!_maatRoot.Akasha) _maatRoot.Akasha = _akasha;")
        elif var_name == "_blind":
            parts.append("if (!_maatRoot.Maat.blind) _maatRoot.Maat.blind = _blind;")
            parts.append("if (!_maatRoot.MaatAkashaBlind) _maatRoot.MaatAkashaBlind = _blind;")
        elif var_name == "_core":
            parts.append("if (!_maatRoot.Maat.core) _maatRoot.Maat.core = _core;")
            parts.append("if (!_maatRoot.MaatAkashaCore) _maatRoot.MaatAkashaCore = _core;")
        parts.append("")

    parts.extend([
        "export const createAkasha = _akasha.create;",
        "export const CodecTag = _akasha.CodecTag;",
        "export const encodeAgqlOptimal = _akasha.encodeAgqlOptimal;",
        "export const decodeAgqlFrame = _akasha.decodeAgqlFrame;",
        "export const configureZrans = _akasha.configureZrans;",
        "export const loadZrans = _akasha.loadZrans;",
        "export const getZransStatus = _akasha.getZransStatus;",
        "export const compressWithZrans = _akasha.compressWithZrans;",
        "export const decompressWithZrans = _akasha.decompressWithZrans;",
        "export const sealEnvelope = _akasha.sealEnvelope;",
        "export const unsealEnvelope = _akasha.unsealEnvelope;",
        "export const akasha = _akasha;",
        "",
        "export const BLIND_PROTOCOL = _blind.PROTOCOL;",
        "export const BLIND_ALG = _blind.ALG;",
        "export const createBlindClient = (opts, ak) => _blind.createBlindClient(ak || _akasha, opts);",
        "export const deriveVaultKeys = _blind.deriveVaultKeys;",
        "export const deriveContainmentTokenHex = _blind.deriveContainmentTokenHex;",
        "export const derivePathTokenHex = _blind.derivePathTokenHex;",
        "export const shredBlindTerms = _blind.shredBlindTerms;",
        "export const sealZeroKeyDoc = _blind.sealZeroKeyDoc;",
        "export const unsealZeroKeyDoc = _blind.unsealZeroKeyDoc;",
        "export const blind = _blind;",
        "",
        "export const Crypto = _core.Crypto;",
        "export const PaymentRequiredError = _core.PaymentRequiredError;",
        "export const parsePaymentChallenge = _core.parsePaymentChallenge;",
        "export const defineContract = _core.defineContract;",
        "export const createDataClient = (opts, ak) => _core.createDataClient(ak || _akasha, opts);",
        "export const createSignClient = _core.createSignClient;",
        "export const createFeedClient = _core.createFeedClient;",
        "export const createMailClient = _core.createMailClient;",
        "export const core = _core;",
        "",
        "export const createAkashaHooks = (reactLib, ak) => _react.createAkashaHooks(reactLib, ak || _akasha);",
        "export const createRealtimeClient = (opts, ak) => _realtime.createRealtimeClient(ak || _akasha, opts);",
        "export const createEphemeralClient = _upstash.createEphemeralClient;",
        "",
        "const MaatAkasha = Object.freeze({",
        "  akasha: _akasha,",
        "  blind: _blind,",
        "  core: _core,",
        "  Crypto: _core.Crypto,",
        "  CodecTag: _akasha.CodecTag,",
        "  defineContract: _core.defineContract,",
        "  createAkasha: _akasha.create,",
        "  createBlindClient,",
        "  createDataClient,",
        "  createSignClient: _core.createSignClient,",
        "  createFeedClient: _core.createFeedClient,",
        "  createMailClient: _core.createMailClient,",
        "  createAkashaHooks,",
        "  createRealtimeClient,",
        "  createEphemeralClient: _upstash.createEphemeralClient,",
        "  PaymentRequiredError: _core.PaymentRequiredError,",
        "  parsePaymentChallenge: _core.parsePaymentChallenge",
        "});",
        "export default MaatAkasha;",
        "",
    ])

    out_path = ROOT / "maat-akasha.mjs"
    out_text = "\n".join(parts)
    out_path.write_text(out_text, encoding="utf-8")
    return out_path


if __name__ == "__main__":
    p = build()
    print(f"BUILT {p} ({p.stat().st_size} bytes)")
