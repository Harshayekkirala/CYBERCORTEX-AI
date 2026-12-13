import axios from 'axios';

/**
 * Typed HTTP client for the CyberCortex FastAPI backend (see cybercortex-ai-backend, /docs for the OpenAPI UI).
 * All data shown in the UI comes from these calls; there is no bundled mock dataset.
 */
export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000';

export const http = axios.create({
  baseURL: API_BASE_URL,
  timeout: 120_000,
  headers: { 'Content-Type': 'application/json' },
});

http.interceptors.response.use(
  (r) => r,
  (error) => {
    if (!error?.response) {
      return Promise.reject(new Error(`Cannot reach the CyberCortex API at ${API_BASE_URL}. Start it with \`cybercortex serve\` (see backend README).`));
    }
    const detail = error.response.data?.detail;
    const message = Array.isArray(detail) ? detail.map((d: { loc?: string[]; msg: string }) => `${(d.loc ?? []).slice(1).join('.')}: ${d.msg}`).join('; ') : detail;
    return Promise.reject(new Error(message ?? `Request failed (${error.response.status})`));
  },
);

export const get = async <T>(url: string, params?: Record<string, unknown>) => (await http.get<T>(url, { params })).data;
export const post = async <T>(url: string, body?: unknown, params?: Record<string, unknown>) => (await http.post<T>(url, body, { params })).data;
export const patch = async <T>(url: string, body?: unknown) => (await http.patch<T>(url, body)).data;
export const put = async <T>(url: string, body?: unknown) => (await http.put<T>(url, body)).data;
export const del = async <T>(url: string) => (await http.delete<T>(url)).data;

/** Drop empty filter values so they are not sent as query parameters. */
export const clean = (o: Record<string, unknown>) =>
  Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && v.length === 0)).map(([k, v]) => [k, Array.isArray(v) ? v.join(',') : v]));
