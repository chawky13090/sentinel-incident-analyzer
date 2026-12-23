import type { Store } from '../application/store';
import {
  decryptText,
  deriveSessionKey,
  encryptWithKey,
  isEnvelope,
  type EncryptedEnvelope,
  type SessionKey
} from '../security/crypto';
import { makeCaseFile, parseCaseFile } from './case-file';

/** Enregistrement persistant : uniquement l'enveloppe chiffrée et la date (aucune donnée en clair). */
export interface SavedSession {
  readonly savedAt: string;
  readonly envelope: EncryptedEnvelope;
}

/** Stockage persistant minimal (IndexedDB dans le navigateur, mémoire dans les tests). */
export interface SaveBackend {
  get(): Promise<unknown>;
  put(v: SavedSession): Promise<void>;
  del(): Promise<void>;
}

const DB = 'sentinel-incident-analyzer';
const STORE = 'autosave';
const KEY = 'session';

function req<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((ok, ko) => {
    r.onsuccess = () => ok(r.result);
    r.onerror = () => ko(r.error ?? new Error('IndexedDB : erreur inconnue.'));
  });
}

export function indexedDbBackend(): SaveBackend {
  const open = (): Promise<IDBDatabase> => {
    if (typeof indexedDB === 'undefined') return Promise.reject(new Error('IndexedDB indisponible.'));
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    return req(r);
  };
  const run = async <T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> => {
    const db = await open();
    try {
      return await req(fn(db.transaction(STORE, mode).objectStore(STORE)));
    } finally {
      db.close();
    }
  };
  return {
    get: () => run('readonly', (s) => s.get(KEY)),
    put: async (v) => void (await run('readwrite', (s) => s.put(v, KEY))),
    del: async () => void (await run('readwrite', (s) => s.delete(KEY)))
  };
}

export function memoryBackend(): SaveBackend {
  let v: SavedSession | undefined;
  return {
    get: () => Promise.resolve(v),
    put: (x) => Promise.resolve(void (v = x)),
    del: () => Promise.resolve(void (v = undefined))
  };
}

const isSaved = (v: unknown): v is SavedSession =>
  v !== null &&
  typeof v === 'object' &&
  typeof (v as SavedSession).savedAt === 'string' &&
  isEnvelope((v as SavedSession).envelope);

export type AutoSaveStatus =
  | { readonly state: 'off' }
  | { readonly state: 'on'; readonly savedAt?: string }
  | { readonly state: 'error'; readonly message: string };

/**
 * Sauvegarde automatique chiffrée de la session d'investigation.
 * La phrase de passe n'est jamais conservée : seule une clé AES non extractible reste en mémoire.
 * Chaque modification (hors démonstration) déclenche, après un court délai, un nouvel
 * enregistrement chiffré (AES-256-GCM, IV neuf) qui remplace le précédent.
 */
export class AutoSave {
  private key: SessionKey | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private saving: Promise<void> = Promise.resolve();
  private current: AutoSaveStatus = { state: 'off' };
  private readonly listeners = new Set<(s: AutoSaveStatus) => void>();

  constructor(
    private readonly store: Store,
    private readonly backend: SaveBackend = indexedDbBackend(),
    private readonly delayMs = 1500
  ) {
    store.subscribe((s) => {
      if (!this.key) return;
      if (s.mode === 'demo') {
        // Le jeu de démonstration ne doit jamais écraser une investigation sauvegardée.
        this.stop();
        return;
      }
      if (s.mode === 'investigation' && !s.busy) this.schedule();
    });
  }

  status(): AutoSaveStatus {
    return this.current;
  }

  onStatus(fn: (s: AutoSaveStatus) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  private setStatus(s: AutoSaveStatus): void {
    this.current = s;
    this.listeners.forEach((l) => l(s));
  }

  /** Date de la sauvegarde existante, sans la déchiffrer. */
  async pending(): Promise<string | null> {
    try {
      const v = await this.backend.get();
      return isSaved(v) ? v.savedAt : null;
    } catch {
      return null;
    }
  }

  /** Active la sauvegarde (nouvelle clé) et enregistre immédiatement la session courante. */
  async enable(password: string): Promise<void> {
    this.key = await deriveSessionKey(password);
    this.setStatus({ state: 'on' });
    if (this.store.get().mode === 'investigation') await this.saveNow();
  }

  /** Arrête les sauvegardes ; la dernière sauvegarde reste disponible. */
  stop(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.key = null;
    this.setStatus({ state: 'off' });
  }

  /** Déchiffre la sauvegarde, recharge la session et reprend la sauvegarde avec la même phrase. */
  async resume(password: string): Promise<void> {
    const v = await this.backend.get();
    if (!isSaved(v)) throw new Error('Aucune sauvegarde disponible.');
    const text = await decryptText(v.envelope, password);
    const c = parseCaseFile(text);
    this.stop();
    this.store.loadCase(c);
    this.key = await deriveSessionKey(password);
    this.setStatus({ state: 'on', savedAt: v.savedAt });
  }

  /** Supprime la sauvegarde persistante et arrête la sauvegarde automatique. */
  async discard(): Promise<void> {
    this.stop();
    await this.saving;
    await this.backend.del();
  }

  private schedule(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.saveNow();
    }, this.delayMs);
  }

  /** Enregistre maintenant (sérialisé : une seule écriture à la fois). */
  saveNow(): Promise<void> {
    this.saving = this.saving.then(async () => {
      const k = this.key;
      if (!k || this.store.get().mode !== 'investigation') return;
      try {
        const json = JSON.stringify(makeCaseFile(this.store.toCase()));
        const envelope = await encryptWithKey(json, k);
        if (this.key !== k) return; // arrêtée ou supprimée pendant le chiffrement
        const savedAt = new Date().toISOString();
        await this.backend.put({ savedAt, envelope });
        this.setStatus({ state: 'on', savedAt });
      } catch (e) {
        this.setStatus({
          state: 'error',
          message: e instanceof Error ? e.message : 'Sauvegarde impossible.'
        });
      }
    });
    return this.saving;
  }
}
