const map: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

/** Escapes text for safe interpolation into generated HTML strings. */
export const escapeHtml = (s: unknown) => String(s).replace(/[&<>"']/g, (c) => map[c]);
