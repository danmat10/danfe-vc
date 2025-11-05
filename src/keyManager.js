import { promises as fs } from "fs";
import { Bls12381G2KeyPair } from "@mattrglobal/jsonld-signatures-bbs";
import controllerDoc from "../data/controllerDocument.json" with { type: "json" };

/**
 * Key manager central: geração, normalização e persistência de chave.
 * - artifacts/issuer-keypair.json   (contém privateKeyBase58 + publicKeyBase58)
 * - artifacts/issuer-public.json    (apenas id/controller/type/publicKeyBase58) <-- usado por verifiers
 */

/* utility: small base58 encoder (bitcoin alphabet) */
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58Encode(bytes) {
  const buffer = bytes instanceof Uint8Array ? Array.from(bytes) : Array.from(bytes);
  const digits = [0];
  for (let i = 0; i < buffer.length; ++i) {
    let carry = buffer[i];
    for (let j = 0; j < digits.length; ++j) {
      const x = (digits[j] << 8) + carry;
      digits[j] = x % 58;
      carry = (x / 58) | 0;
    }
    while (carry) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let result = "";
  for (let k = 0; k < buffer.length && buffer[k] === 0; ++k) {
    result += BASE58_ALPHABET[0];
  }
  for (let q = digits.length - 1; q >= 0; --q) {
    result += BASE58_ALPHABET[digits[q]];
  }
  return result;
}

function toUint8(v) {
  if (!v) return null;
  if (v instanceof Uint8Array) return v;
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(v)) return new Uint8Array(v);
  if (Array.isArray(v) && v.every(n => Number.isInteger(n))) return Uint8Array.from(v);
  if (typeof v === "object" && v.type === "Buffer" && Array.isArray(v.data)) return Uint8Array.from(v.data);
  if (typeof v === "string") {
    // heuristic: base64 likely contains + or / or ends with =
    if (v.includes("+") || v.includes("/") || v.endsWith("=")) {
      return Uint8Array.from(Buffer.from(v, "base64"));
    }
  }
  return null;
}

async function readJSON(path) {
  try {
    const txt = await fs.readFile(path, "utf8");
    return JSON.parse(txt);
  } catch (e) {
    return null;
  }
}
async function writeJSON(path, obj) {
  await fs.mkdir("./artifacts", { recursive: true });
  await fs.writeFile(path, JSON.stringify(obj, null, 2), "utf8");
}

/**
 * Normalize a key object (various persisted shapes) into base58 form.
 * Returns object with at least: id, controller, type, publicKeyBase58 (and privateKeyBase58 if available)
 */
function normalizeToBase58(obj = {}) {
  const out = { ...(obj || {}) };

  // if already base58, nothing to do
  if (!out.publicKeyBase58) {
    const candidates = [out.publicKeyBuffer, out.publicKey, out.publicKeyBase64];
    for (const c of candidates) {
      const u = toUint8(c);
      if (u) {
        out.publicKeyBase58 = base58Encode(u);
        delete out.publicKeyBuffer;
        delete out.publicKey;
        delete out.publicKeyBase64;
        break;
      }
    }
  }

  if (!out.privateKeyBase58) {
    const candidates = [out.privateKeyBuffer, out.privateKey, out.privateKeyBase64];
    for (const c of candidates) {
      const u = toUint8(c);
      if (u) {
        out.privateKeyBase58 = base58Encode(u);
        delete out.privateKeyBuffer;
        delete out.privateKey;
        delete out.privateKeyBase64;
        break;
      }
    }
  }

  return out;
}

/**
 * getOrCreateKeyPair(options)
 * - If a private artifact exists, returns normalized private key object.
 * - Else tries to generate a new key using Bls12381G2KeyPair.generate() and persist both private and public JSON.
 * - If generate() not available, will attempt to read ./data/keyPair.json and normalize it.
 */
export async function getOrCreateKeyPair({ forceCreate = false } = {}) {
  const privatePath = "./artifacts/issuer-keypair.json";

  if (!forceCreate) {
    const existing = await readJSON(privatePath);
    if (existing) {
      return normalizeToBase58(existing);
    }
  }

  // Need to create a new key
  if (typeof Bls12381G2KeyPair.generate !== "function") {
    // If generation isn't available, try to fallback to data/keyPair.json and fail with a clear message
    const dataObj = await readJSON(dataFallback);
    if (dataObj) {
      return normalizeToBase58(dataObj);
    }
    throw new Error(
      "A biblioteca Bls12381G2KeyPair não expõe 'generate' e não foi encontrado data/keyPair.json. Atualize a dependência ou forneça keyPair."
    );
  }

  const controller = controllerDoc && controllerDoc.id ? controllerDoc.id : "did:example:489398593";
  const id = `${controller}#test`;

  // generate
  const kp = await Bls12381G2KeyPair.generate({ controller, id });

  // try to export privateKey included
  let exported;
  if (typeof kp.export === "function") {
    try {
      exported = await kp.export({ privateKey: true });
    } catch (e) {
      exported = kp;
    }
  } else {
    exported = kp;
  }

  // Normalize to base58
  const normalized = normalizeToBase58(exported);

  // Ensure some fields
  normalized.id = normalized.id || id;
  normalized.controller = normalized.controller || controller;
  normalized.type = normalized.type || "Bls12381G2Key2020";

  // Persist private (includes privateKeyBase58) and public-only
  await writeJSON(privatePath, normalized);

  // Save public-only JSON
  const publicOnly = {
    id: normalized.id,
    type: normalized.type,
    controller: normalized.controller,
  };
  if (normalized.publicKeyBase58) publicOnly.publicKeyBase58 = normalized.publicKeyBase58;
  if (!publicOnly.publicKeyBase58 && normalized.publicKeyBase64) publicOnly.publicKeyBase64 = normalized.publicKeyBase64;
  await writeJSON("./artifacts/issuer-public.json", publicOnly);

  return normalized;
}

/**
 * getPublicKeyEntry()
 * - returns the public-only entry that the Document Loader should expose to verifiers.
 * - prefers artifacts/issuer-public.json, falls back to artifacts/issuer-keypair.json or data/keyPair.json
 * - result: { id, type, controller, publicKeyBase58 | publicKeyBase64 }
 */
export async function getPublicKeyEntry() {
  const publicPath = "./artifacts/issuer-public.json";
  const privatePath = "./artifacts/issuer-keypair.json";

  const pub = await readJSON(publicPath);
  if (pub && pub.id) return pub;

  const priv = await readJSON(privatePath);
  if (priv && priv.id) {
    const normalized = normalizeToBase58(priv);
    const publicOnly = {
      id: normalized.id,
      type: normalized.type || "Bls12381G2Key2020",
      controller: normalized.controller,
    };
    if (normalized.publicKeyBase58) publicOnly.publicKeyBase58 = normalized.publicKeyBase58;
    else if (normalized.publicKeyBase64) publicOnly.publicKeyBase64 = normalized.publicKeyBase64;
    // persist a public-only cache for future runs
    await writeJSON(publicPath, publicOnly);
    return publicOnly;
  }

  return null;
}

/**
 * loadForConstructor()
 * - returns an object suitable to pass to new Bls12381G2KeyPair(...)
 *   (prefers privateKeyBase58 if available, plus id/controller/type)
 */
export async function loadForConstructor() {
  const privatePath = "./artifacts/issuer-keypair.json";
  const dataFallback = "./data/keyPair.json";

  const priv = await readJSON(privatePath);
  if (priv && priv.id) return normalizeToBase58(priv);

  const dataObj = await readJSON(dataFallback);
  if (dataObj && dataObj.id) return normalizeToBase58(dataObj);

  return null;
}