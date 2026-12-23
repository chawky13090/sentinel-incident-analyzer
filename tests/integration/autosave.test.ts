import { describe, expect, it } from 'vitest';
import { Store } from '../../src/application/store';
import { AutoSave, memoryBackend, type SavedSession } from '../../src/session/autosave';
import { file } from '../helpers/pipeline';

const PASS = 'phrase de passe de test 2026';
const CSV =
  'Threat ID,Endpoint,Process Name,Action,Status\n1900000000000000001,LAB-WS-001,demo.exe,kill,success\n';

async function setup() {
  const backend = memoryBackend();
  const store = new Store();
  const auto = new AutoSave(store, backend, 0);
  return { backend, store, auto };
}

describe('Sauvegarde automatique chiffrée', () => {
  it('ne stocke que du chiffré, et restaure la session avec la bonne phrase', async () => {
    const { backend, store, auto } = await setup();
    await store.importFiles([file('threats.csv', CSV)]);
    await auto.enable(PASS);
    const uid = store.get().analysis!.incidents[0]!.uid;
    store.comment(uid, 'note analyste confidentielle');
    await new Promise((r) => setTimeout(r, 10));
    await auto.saveNow();
    const saved = (await backend.get()) as SavedSession;
    const raw = JSON.stringify(saved);
    expect(raw).not.toContain('LAB-WS-001');
    expect(raw).not.toContain('confidentielle');
    expect(saved.envelope.cipher).toBe('AES-256-GCM');

    const store2 = new Store();
    const auto2 = new AutoSave(store2, backend, 0);
    expect(await auto2.pending()).toBe(saved.savedAt);
    await expect(auto2.resume('mauvaise phrase de passe')).rejects.toThrow(/Déchiffrement impossible/);
    await auto2.resume(PASS);
    expect(store2.get().files).toHaveLength(1);
    expect(
      store2
        .get()
        .triage.get(uid)
        ?.history.some((h) => h.text.includes('note analyste confidentielle'))
    ).toBe(true);
    expect(auto2.status().state).toBe('on');
  }, 30_000);

  it('le mode démonstration n’écrase jamais une sauvegarde', async () => {
    const { backend, store, auto } = await setup();
    await store.importFiles([file('threats.csv', CSV)]);
    await auto.enable(PASS);
    const before = JSON.stringify(await backend.get());
    await store.loadDemo();
    await new Promise((r) => setTimeout(r, 20));
    expect(auto.status().state).toBe('off');
    expect(JSON.stringify(await backend.get())).toBe(before);
  }, 30_000);

  it('refuse une phrase de passe courte et supprime la sauvegarde sur demande', async () => {
    const { backend, store, auto } = await setup();
    await expect(auto.enable('court')).rejects.toThrow(/12 caractères/);
    await store.importFiles([file('threats.csv', CSV)]);
    await auto.enable(PASS);
    expect(await auto.pending()).not.toBeNull();
    await auto.discard();
    expect(await backend.get()).toBeUndefined();
    expect(await auto.pending()).toBeNull();
  }, 30_000);
});
