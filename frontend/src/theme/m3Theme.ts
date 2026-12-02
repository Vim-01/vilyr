import type { ThemeMode, ThemeSeed } from '../types';

export interface SeedPreset {
  id: ThemeSeed;
  hue: number;
  chroma: number;
  swatch: string;
}

export const SEED_PRESETS: SeedPreset[] = [
  { id: 'system', hue: 205, chroma: 0.14, swatch: 'linear-gradient(135deg, #0077b6, #7b2cbf)' },
  { id: 'ocean', hue: 206, chroma: 0.14, swatch: '#0284c7' },
  { id: 'indigo', hue: 264, chroma: 0.15, swatch: '#4f46e5' },
  { id: 'sage', hue: 154, chroma: 0.13, swatch: '#0d9488' },
  { id: 'terracotta', hue: 28, chroma: 0.145, swatch: '#d9534f' },
  { id: 'iris', hue: 302, chroma: 0.145, swatch: '#9333ea' },
  { id: 'amber', hue: 72, chroma: 0.135, swatch: '#d97706' },
];

const LS_SEED = 'shunt.themeSeed';
const LS_MODE = 'shunt.themeMode';

function srgbToLinear(c: number): number {
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
}

function rgbToOklch(r8: number, g8: number, b8: number): { l: number; c: number; h: number } {
  const r = srgbToLinear(r8 / 255);
  const g = srgbToLinear(g8 / 255);
  const b = srgbToLinear(b8 / 255);

  const l_ = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b);
  const m_ = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b);
  const s_ = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b);

  const l = 0.2104542553 * l_ + 0.793617785 * m_ - 0.0040720468 * s_;
  const a = 1.9779984951 * l_ - 2.428592205 * m_ + 0.4505937099 * s_;
  const bk = 0.0259040371 * l_ + 0.7827717662 * m_ - 0.808675766 * s_;

  const c = Math.hypot(a, bk);
  let h = (Math.atan2(bk, a) * 180) / Math.PI;
  if (h < 0) h += 360;
  return { l, c, h };
}

function parseComputedColor(css: string): [number, number, number] | null {
  const rgbMatch = css.match(/rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)/i);
  if (rgbMatch) {
    return [Number(rgbMatch[1]), Number(rgbMatch[2]), Number(rgbMatch[3])];
  }
  const srgbMatch = css.match(/color\(\s*srgb\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)/i);
  if (srgbMatch) {
    return [
      Math.round(Number(srgbMatch[1]) * 255),
      Math.round(Number(srgbMatch[2]) * 255),
      Math.round(Number(srgbMatch[3]) * 255),
    ];
  }
  return null;
}

/**
 * Probes OS `AccentColor` through the live DOM style engine.
 * Falls back gracefully when headless/Linux portals report achromatic gray.
 */
export function probeSystemAccent(): { hue: number; chroma: number; detected: boolean } {
  if (typeof document === 'undefined' || !document.body) {
    return { hue: 206, chroma: 0.14, detected: false };
  }
  try {
    const probe = document.createElement('span');
    probe.style.cssText = 'position:absolute;width:0;height:0;overflow:hidden;color:AccentColor';
    document.body.appendChild(probe);
    const computed = getComputedStyle(probe).color;
    probe.remove();

    const rgb = parseComputedColor(computed);
    if (!rgb) return { hue: 206, chroma: 0.14, detected: false };
    const { c, h } = rgbToOklch(rgb[0], rgb[1], rgb[2]);
    if (c < 0.04 || Number.isNaN(h)) {
      return { hue: 206, chroma: 0.14, detected: false };
    }
    return {
      hue: Math.round(h),
      chroma: Number(Math.min(0.17, Math.max(0.1, c)).toFixed(3)),
      detected: true,
    };
  } catch {
    return { hue: 206, chroma: 0.14, detected: false };
  }
}

export function loadSavedTheme(): { seed: ThemeSeed; mode: ThemeMode } {
  try {
    const rawSeed = typeof localStorage !== 'undefined' ? (localStorage.getItem(LS_SEED) as ThemeSeed | null) : null;
    const rawMode = typeof localStorage !== 'undefined' ? (localStorage.getItem(LS_MODE) as ThemeMode | null) : null;
    const seed = SEED_PRESETS.some((p) => p.id === rawSeed) ? (rawSeed as ThemeSeed) : 'system';
    const mode: ThemeMode = rawMode === 'light' || rawMode === 'dark' || rawMode === 'auto' ? rawMode : 'auto';
    return { seed, mode };
  } catch {
    return { seed: 'system', mode: 'auto' };
  }
}

export function saveThemeLocal(seed: ThemeSeed, mode: ThemeMode): void {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(LS_SEED, seed);
      localStorage.setItem(LS_MODE, mode);
    }
  } catch {
    /* ignore storage quota/privacy restrictions */
  }
}

export function applyMaterialYouTheme(seed: ThemeSeed, mode: ThemeMode): {
  resolvedDark: boolean;
  systemDetected: boolean;
} {
  const root = document.documentElement;
  const prefersDark =
    typeof window !== 'undefined' &&
    window.matchMedia &&
    window.matchMedia('(prefers-color-scheme: dark)').matches;
  const resolvedDark = mode === 'dark' || (mode === 'auto' && prefersDark);

  let hue = 206;
  let chroma = 0.14;
  let systemDetected = false;

  if (seed === 'system') {
    const probed = probeSystemAccent();
    hue = probed.hue;
    chroma = probed.chroma;
    systemDetected = probed.detected;
  } else {
    const preset = SEED_PRESETS.find((p) => p.id === seed);
    if (preset) {
      hue = preset.hue;
      chroma = preset.chroma;
    }
  }

  root.dataset.theme = resolvedDark ? 'dark' : 'light';
  root.style.setProperty('--md-h', String(hue));
  root.style.setProperty('--md-c', String(chroma));
  root.style.setProperty('--md-h2', String((hue + 38) % 360));
  root.style.setProperty('--md-h3', String((hue + 125) % 360));

  return { resolvedDark, systemDetected };
}
