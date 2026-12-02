/** Cabecera Authorization con el token de la sesión actual (vacía si no hay sesión). */
export function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem('cti_token')
  return token ? { ...extra, Authorization: `Bearer ${token}` } : { ...extra }
}
