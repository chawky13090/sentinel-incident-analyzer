/**
 * Chiffrement facultatif des dossiers exportés : PBKDF2-HMAC-SHA-256 (600 000 itérations,
 * sel 16 octets) -> AES-256-GCM (IV 12 octets). Primitives natives Web Crypto uniquement.
 * En l'absence de Web Crypto, le chiffrement est refusé : aucune solution de repli.
 */
export const KDF_ITERATIONS = 600_000;
const MAGIC = 'SIA-ENC1';

export interface EncryptedEnvelope {
  readonly format: typeof MAGIC;
  readonly kdf: 'PBKDF2-SHA256';
  readonly iterations: number;
  readonly cipher: 'AES-256-GCM';
  readonly salt: string;
  readonly iv: string;
  readonly data: string;
}

function subtle(): SubtleCrypto {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error('Web Crypto indisponible dans ce contexte : chiffrement impossible.');
  return s;
}

const b64 = (u: Uint8Array): string => {
  let s = '';
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
};
const unb64 = (s: string): Uint8Array => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function deriveKey(password: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const base = await subtle().importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, [
    'deriveKey'
  ]);
  return subtle().deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: salt as BufferSource, iterations },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptText(
  plain: string,
  password: string,
  iterations = KDF_ITERATIONS
): Promise<EncryptedEnvelope> {
  if (password.length < 12) throw new Error('La phrase de passe doit comporter au moins 12 caractères.');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt, iterations);
  const ct = new Uint8Array(
    await subtle().encrypt({ name: 'AES-GCM', iv: iv as BufferSource }, key, new TextEncoder().encode(plain))
  );
  return {
    format: MAGIC,
    kdf: 'PBKDF2-SHA256',
    iterations,
    cipher: 'AES-256-GCM',
    salt: b64(salt),
    iv: b64(iv),
    data: b64(ct)
  };
}

/** Clé de session dérivée une seule fois (non extractible), réutilisée pour chaque sauvegarde. */
export interface SessionKey {
  readonly key: CryptoKey;
  readonly salt: Uint8Array;
  readonly iterations: number;
}

export async function deriveSessionKey(password: string, iterations = KDF_ITERATIONS): Promise<SessionKey> {
  if (password.length < 12) throw new Error('La phrase de passe doit comporter au moins 12 caractères.');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return { key: await deriveKey(password, salt, iterations), salt, iterations };
}

/** Chiffre avec une clé de session : IV aléatoire neuf à chaque appel. Déchiffrable par `decryptText`. */
export async function encryptWithKey(plain: string, k: SessionKey): Promise<EncryptedEnvelope> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await subtle().encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource },
      k.key,
      new TextEncoder().encode(plain)
    )
  );
  return {
    format: MAGIC,
    kdf: 'PBKDF2-SHA256',
    iterations: k.iterations,
    cipher: 'AES-256-GCM',
    salt: b64(k.salt),
    iv: b64(iv),
    data: b64(ct)
  };
}

export function isEnvelope(v: unknown): v is EncryptedEnvelope {
  return v !== null && typeof v === 'object' && (v as Record<string, unknown>)['format'] === MAGIC;
}

export async function decryptText(env: EncryptedEnvelope, password: string): Promise<string> {
  if (!Number.isInteger(env.iterations) || env.iterations < 100_000 || env.iterations > 10_000_000)
    throw new Error('Paramètres de dérivation invalides.');
  const key = await deriveKey(password, unb64(env.salt), env.iterations);
  try {
    const pt = await subtle().decrypt(
      { name: 'AES-GCM', iv: unb64(env.iv) as BufferSource },
      key,
      unb64(env.data) as BufferSource
    );
    return new TextDecoder().decode(pt);
  } catch {
    throw new Error('Déchiffrement impossible : phrase de passe incorrecte ou fichier altéré.');
  }
}
