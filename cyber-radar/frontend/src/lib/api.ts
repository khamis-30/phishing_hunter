import { useMutation, useQuery, useQueryClient, type UseQueryOptions } from '@tanstack/react-query'

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message)
  }
}

export type Params = Record<string, string | number | boolean | null | undefined | string[]>

export function query(params: Params = {}): string {
  const out = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue
    for (const v of Array.isArray(value) ? value : [value]) out.append(key, String(v))
  }
  const text = out.toString()
  return text ? `?${text}` : ''
}

export async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      credentials: 'same-origin',
      headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new ApiError(0, 'The server cannot be reached. Check that it is running')
  }
  if (!response.ok) {
    const data = (await response.json().catch(() => null)) as { detail?: string } | null
    if (response.status === 401 && path !== '/auth/login') window.dispatchEvent(new Event('radar:signed-out'))
    throw new ApiError(response.status, data?.detail ?? `The server answered with error ${response.status}`)
  }
  return (response.status === 204 ? undefined : await response.json()) as T
}

type Options<T> = Omit<UseQueryOptions<T, ApiError>, 'queryKey' | 'queryFn'>

/** The first path segment is the query key, so live messages can refresh a whole area at once. */
export function useApi<T>(path: string, params: Params = {}, options: Options<T> = {}) {
  const url = path + query(params)
  return useQuery<T, ApiError>({
    queryKey: [path.split('/')[1], url],
    queryFn: () => api<T>(url),
    placeholderData: (previous) => previous,
    ...options,
  })
}

export function useAction<V, T = unknown>(run: (value: V) => Promise<T>, refresh: string[], onDone?: (result: T) => void) {
  const client = useQueryClient()
  return useMutation<T, ApiError, V>({
    mutationFn: run,
    onSuccess: async (result) => {
      await Promise.all(refresh.map((key) => client.invalidateQueries({ queryKey: [key] })))
      onDone?.(result)
    },
  })
}
