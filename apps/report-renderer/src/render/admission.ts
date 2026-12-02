import { RenderError } from './contract';

interface Waiter {
  resolve: (release: () => void) => void;
  reject: (error: unknown) => void;
}

/** The caller went away while queued. */
export class AdmissionAbortedError extends Error {
  constructor() {
    super('admission aborted');
    this.name = 'AdmissionAbortedError';
  }
}

/**
 * Admission of renders (D1): at most `concurrency` at once, then a FIFO queue of at most
 * `queueMax` waiters; beyond that `render_busy` (503, Retry-After 5). A queued caller that goes
 * away (signal) leaves the queue.
 */
export class Admission {
  private running = 0;
  private readonly queue: Waiter[] = [];

  constructor(
    private readonly concurrency: number,
    private readonly queueMax: number,
    private readonly onChange?: (inflight: number, queued: number) => void,
  ) {}

  get inflight(): number {
    return this.running;
  }

  get queued(): number {
    return this.queue.length;
  }

  /** Resolves with a release function once the caller may render; rejects `render_busy`. */
  acquire(signal?: AbortSignal): Promise<() => void> {
    if (signal?.aborted) return Promise.reject(new AdmissionAbortedError());
    if (this.running < this.concurrency) {
      this.running += 1;
      this.changed();
      return Promise.resolve(this.releaser());
    }
    if (this.queue.length >= this.queueMax) return Promise.reject(new RenderError('render_busy'));
    return new Promise<() => void>((resolve, reject) => {
      const waiter: Waiter = { resolve, reject };
      this.queue.push(waiter);
      this.changed();
      signal?.addEventListener(
        'abort',
        () => {
          const index = this.queue.indexOf(waiter);
          if (index < 0) return;
          this.queue.splice(index, 1);
          this.changed();
          reject(new AdmissionAbortedError());
        },
        { once: true },
      );
    });
  }

  private releaser(): () => void {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const next = this.queue.shift();
      if (next) next.resolve(this.releaser());
      else this.running -= 1;
      this.changed();
    };
  }

  private changed(): void {
    this.onChange?.(this.running, this.queue.length);
  }
}
