/** Settings kept in this browser only (see /privacy). */
import { browser } from '$app/environment';

const KEY = 'satprobe:settings';

export interface Settings {
  /** `google`, `cloudflare` or an https DoH URL. */
  resolver: string;
  web: boolean;
}

const DEFAULTS: Settings = { resolver: 'google', web: true };

function read(): Settings {
  if (!browser) return { ...DEFAULTS };
  try {
    const raw: unknown = JSON.parse(localStorage.getItem(KEY) ?? '{}');
    const o = (raw && typeof raw === 'object' ? raw : {}) as Partial<Settings>;
    return {
      resolver: typeof o.resolver === 'string' && o.resolver ? o.resolver : DEFAULTS.resolver,
      web: typeof o.web === 'boolean' ? o.web : DEFAULTS.web
    };
  } catch {
    return { ...DEFAULTS };
  }
}

export const settings: Settings = $state(read());

export function saveSettings(): void {
  const changed = settings.resolver !== DEFAULTS.resolver || settings.web !== DEFAULTS.web;
  if (changed) localStorage.setItem(KEY, JSON.stringify(settings));
  else localStorage.removeItem(KEY);
}

export function clearSettings(): void {
  localStorage.removeItem(KEY);
  Object.assign(settings, DEFAULTS);
}

export function hasStoredSettings(): boolean {
  return browser && localStorage.getItem(KEY) !== null;
}
