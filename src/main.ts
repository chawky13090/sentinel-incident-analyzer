import { Store } from './application/store';
import { mountApp } from './ui/app';

const root = document.getElementById('app');
if (root) mountApp(root, new Store());
