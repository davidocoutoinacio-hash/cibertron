// Checagens de forma (internas, não exportadas pelo pacote)
export const str = (v: unknown, max = 256) => typeof v === 'string' && v.length > 0 && v.length <= max;
export const num = (v: unknown) => typeof v === 'number' && Number.isFinite(v);
