import type { JSX } from 'preact';

const base = (d: string, size = 20): JSX.Element => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    stroke-width="2"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
  >
    <path d={d} />
  </svg>
);

export const IconShield = (p: { size?: number }) =>
  base('M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z', p.size);
export const IconServer = (p: { size?: number }) =>
  base('M4 6h16M4 12h16M4 18h16M7 6v.01M7 12v.01M7 18v.01', p.size);
export const IconRoute = (p: { size?: number }) =>
  base('M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9a9 9 0 0 1-9 9', p.size);
export const IconCpu = (p: { size?: number }) =>
  base('M7 7h10v10H7zM9 3v4M15 3v4M9 17v4M15 17v4M3 9h4M3 15h4M17 9h4M17 15h4', p.size);
export const IconActivity = (p: { size?: number }) =>
  base('M22 12h-4l-3 9L9 3l-3 9H2', p.size);
export const IconPlus = (p: { size?: number }) => base('M12 5v14M5 12h14', p.size);
export const IconRefresh = (p: { size?: number }) =>
  base('M21 12a9 9 0 1 1-2.64-6.36M21 3v6h-6', p.size);
export const IconTrash = (p: { size?: number }) =>
  base('M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6', p.size);
export const IconDownload = (p: { size?: number }) =>
  base('M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3', p.size);
export const IconLogout = (p: { size?: number }) =>
  base('M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9', p.size);
export const IconWarning = (p: { size?: number }) =>
  base('M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0zM12 9v4M12 17h.01', p.size);
export const IconPlay = (p: { size?: number }) => base('M5 3l14 9-14 9V3z', p.size);
export const IconEdit = (p: { size?: number }) =>
  base('M12 20h9M16.5 3.5a2.12 2.12 0 1 1 3 3L7 19l-4 1 1-4L16.5 3.5z', p.size);
