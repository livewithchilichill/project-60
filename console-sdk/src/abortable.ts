export function abortable<T>(operation: () => Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const cleanup = () => signal.removeEventListener('abort', onAbort);
    const onAbort = () => { cleanup(); reject(signal.reason); };
    if (signal.aborted) { reject(signal.reason); return; }
    signal.addEventListener('abort', onAbort, { once: true });
    try {
      operation().then((value) => { cleanup(); resolve(value); }, (error) => { cleanup(); reject(error); });
    } catch (error) { cleanup(); reject(error); }
  });
}
