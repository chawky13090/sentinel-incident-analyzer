import { Store } from './application/store';
import { AutoSave } from './session/autosave';
import { mountApp } from './ui/app';

const root = document.getElementById('app');
if (root) {
  const store = new Store();
  mountApp(root, store, new AutoSave(store));
}
