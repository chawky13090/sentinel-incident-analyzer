/** Options de confidentialité appliquées aux exports (jamais aux données en mémoire). */
export interface PrivacyOptions {
  readonly anonymizeUsers: boolean;
  readonly pseudonymizeHosts: boolean;
  readonly maskIps: boolean;
  readonly maskPaths: boolean;
}

export const NO_PRIVACY: PrivacyOptions = {
  anonymizeUsers: false,
  pseudonymizeHosts: false,
  maskIps: false,
  maskPaths: false
};

/** Pseudonymiseur déterministe pour un export donné (mêmes valeurs -> même alias). */
export class Pseudonymizer {
  private readonly users = new Map<string, string>();
  private readonly hosts = new Map<string, string>();
  constructor(readonly opts: PrivacyOptions) {}

  user(v: string | undefined): string | undefined {
    if (!v || !this.opts.anonymizeUsers) return v;
    const k = v.toLowerCase();
    if (!this.users.has(k)) this.users.set(k, `UTILISATEUR-${String(this.users.size + 1).padStart(3, '0')}`);
    return this.users.get(k);
  }

  host(v: string | undefined): string | undefined {
    if (!v || !this.opts.pseudonymizeHosts) return v;
    const k = v.toLowerCase();
    if (!this.hosts.has(k)) this.hosts.set(k, `POSTE-${String(this.hosts.size + 1).padStart(3, '0')}`);
    return this.hosts.get(k);
  }

  /** Applique l'ensemble des masquages à un texte libre (ligne de commande, chemin…). */
  text(v: string | undefined): string | undefined {
    if (v === undefined) return v;
    let s = v;
    if (this.opts.maskIps) {
      s = s
        .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, '[IP]')
        .replace(/\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b/gi, (m) =>
          m.split(':').length >= 3 && /[0-9a-f]/i.test(m) ? '[IPv6]' : m
        );
    }
    if (this.opts.maskPaths || this.opts.anonymizeUsers) {
      s = s
        .replace(/([a-z]:\\users\\)([^\\\s"']+)/gi, (_m, a: string) => `${a}<utilisateur>`)
        .replace(/(\/(?:home|Users)\/)([^/\s"']+)/g, (_m, a: string) => `${a}<utilisateur>`);
    }
    if (this.opts.anonymizeUsers) for (const [k, alias] of this.users) s = replaceAllCi(s, k, alias);
    if (this.opts.pseudonymizeHosts) for (const [k, alias] of this.hosts) s = replaceAllCi(s, k, alias);
    return s;
  }
}

function replaceAllCi(s: string, needle: string, rep: string): string {
  if (needle.length < 3) return s;
  const lower = s.toLowerCase();
  let out = '';
  let i = 0;
  for (;;) {
    const j = lower.indexOf(needle, i);
    if (j < 0) break;
    out += s.slice(i, j) + rep;
    i = j + needle.length;
  }
  return out + s.slice(i);
}
