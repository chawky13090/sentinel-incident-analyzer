/** Limites défensives (configurables dans Paramètres, bornées ici). */
export interface Limits {
  readonly maxFileBytes: number;
  readonly maxFiles: number;
  readonly maxRecords: number;
  readonly maxFieldChars: number;
  readonly maxJsonDepth: number;
  readonly maxColumns: number;
  readonly maxFlattenedFields: number;
}

export const DEFAULT_LIMITS: Limits = {
  maxFileBytes: 100 * 1024 * 1024,
  maxFiles: 50,
  maxRecords: 200_000,
  maxFieldChars: 32_768,
  maxJsonDepth: 64,
  maxColumns: 512,
  maxFlattenedFields: 2_000
};

export const HARD_LIMITS: Limits = {
  maxFileBytes: 500 * 1024 * 1024,
  maxFiles: 200,
  maxRecords: 1_000_000,
  maxFieldChars: 262_144,
  maxJsonDepth: 256,
  maxColumns: 2_048,
  maxFlattenedFields: 10_000
};

/** Applique les bornes maximales à une configuration fournie par l'utilisateur. */
export function clampLimits(input: Partial<Limits>): Limits {
  const out: Record<string, number> = {};
  for (const key of Object.keys(DEFAULT_LIMITS) as (keyof Limits)[]) {
    const v = input[key];
    const ok = typeof v === 'number' && Number.isFinite(v) && v > 0;
    out[key] = Math.min(ok ? Math.floor(v) : DEFAULT_LIMITS[key], HARD_LIMITS[key]);
  }
  return out as unknown as Limits;
}

export class LimitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LimitError';
  }
}
