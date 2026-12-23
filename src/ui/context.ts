import type { Store } from '../application/store';
import type { AutoSave } from '../session/autosave';

export type Route =
  | { name: 'dashboard' }
  | { name: 'import' }
  | { name: 'incidents'; query?: string }
  | { name: 'incident'; uid: string; tab?: string }
  | { name: 'threats' }
  | { name: 'timeline' }
  | { name: 'correlation' }
  | { name: 'iocs' }
  | { name: 'mitre' }
  | { name: 'ai' }
  | { name: 'rules' }
  | { name: 'reports'; uid?: string }
  | { name: 'session' }
  | { name: 'settings' };

export interface Ctx {
  readonly store: Store;
  readonly autosave: AutoSave;
  go(r: Route): void;
}
