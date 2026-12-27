type ListenerMap = {
  open: Set<(ev: Event) => void>;
  message: Set<(ev: MessageEvent) => void>;
  error: Set<(ev: Event) => void>;
  close: Set<(ev: CloseEvent) => void>;
};

export class ControllableWebSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;

  static instances: ControllableWebSocket[] = [];
  static throwOnConstruct = false;

  static reset() {
    ControllableWebSocket.instances = [];
    ControllableWebSocket.throwOnConstruct = false;
  }

  static latest(): ControllableWebSocket {
    const last = ControllableWebSocket.instances[ControllableWebSocket.instances.length - 1];
    if (!last) {
      throw new Error('Expected at least one MockWebSocket instance, found none');
    }
    return last;
  }

  readonly CONNECTING = 0;
  readonly OPEN = 1;
  readonly CLOSING = 2;
  readonly CLOSED = 3;

  readonly url: string;
  readyState = ControllableWebSocket.CONNECTING;
  closeCalls = 0;

  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;

  private listeners: ListenerMap = {
    open: new Set(),
    message: new Set(),
    error: new Set(),
    close: new Set(),
  };

  constructor(url: string | URL) {
    if (ControllableWebSocket.throwOnConstruct) {
      throw new DOMException('Invalid WebSocket URL', 'SyntaxError');
    }
    this.url = String(url);
    ControllableWebSocket.instances.push(this);
  }

  addEventListener<K extends keyof ListenerMap>(
    type: K,
    cb: ListenerMap[K] extends Set<infer F> ? F : never,
  ) {
    (this.listeners[type] as Set<unknown>).add(cb);
  }

  removeEventListener<K extends keyof ListenerMap>(
    type: K,
    cb: ListenerMap[K] extends Set<infer F> ? F : never,
  ) {
    (this.listeners[type] as Set<unknown>).delete(cb);
  }

  send(_data: string | ArrayBufferLike | Blob | ArrayBufferView) {}

  close() {
    this.closeCalls += 1;
    if (this.readyState === ControllableWebSocket.CLOSED) return;
    this.readyState = ControllableWebSocket.CLOSED;
    const ev = new CloseEvent('close', { code: 1000, wasClean: true });
    this.onclose?.(ev);
    for (const cb of [...this.listeners.close]) cb(ev);
  }

  simulateOpen() {
    this.readyState = ControllableWebSocket.OPEN;
    const ev = new Event('open');
    this.onopen?.(ev);
    for (const cb of [...this.listeners.open]) cb(ev);
  }

  simulateMessage(payload: unknown) {
    const data = typeof payload === 'string' ? payload : JSON.stringify(payload);
    const ev = new MessageEvent('message', { data });
    this.onmessage?.(ev);
    for (const cb of [...this.listeners.message]) cb(ev);
  }

  simulateRawMessage(data: unknown) {
    const ev = new MessageEvent('message', { data });
    this.onmessage?.(ev);
    for (const cb of [...this.listeners.message]) cb(ev);
  }

  simulateError(autoClose = false) {
    const ev = new Event('error');
    this.onerror?.(ev);
    for (const cb of [...this.listeners.error]) cb(ev);
    if (autoClose && this.readyState !== ControllableWebSocket.CLOSED) {
      this.simulateServerClose(1006, 'Abnormal Closure');
    }
  }

  simulateServerClose(code = 1006, reason = 'Abnormal Closure') {
    if (this.readyState === ControllableWebSocket.CLOSED) return;
    this.readyState = ControllableWebSocket.CLOSED;
    const ev = new CloseEvent('close', { code, reason, wasClean: code === 1000 });
    this.onclose?.(ev);
    for (const cb of [...this.listeners.close]) cb(ev);
  }
}

export function installMockWebSocket() {
  ControllableWebSocket.reset();
  const original = globalThis.WebSocket;
  Object.defineProperty(globalThis, 'WebSocket', {
    writable: true,
    configurable: true,
    value: ControllableWebSocket,
  });
  Object.defineProperty(window, 'WebSocket', {
    writable: true,
    configurable: true,
    value: ControllableWebSocket,
  });
  return () => {
    ControllableWebSocket.reset();
    Object.defineProperty(globalThis, 'WebSocket', {
      writable: true,
      configurable: true,
      value: original,
    });
    Object.defineProperty(window, 'WebSocket', {
      writable: true,
      configurable: true,
      value: original,
    });
  };
}
