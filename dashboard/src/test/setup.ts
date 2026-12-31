import '@testing-library/jest-dom/vitest';

import { cleanup } from '@testing-library/react';
import { afterEach, beforeEach, vi } from 'vitest';

let mockViewportWidth = 1200;
let mockViewportHeight = 528;
let mockIsMobileMedia = false;
const mediaListeners = new Set<(e: MediaQueryListEvent) => void>();

export function setMockViewportSize(width: number, height: number) {
  mockViewportWidth = width;
  mockViewportHeight = height;
}

let mockReducedMotion = false;

export function setMockReducedMotion(reduced: boolean) {
  mockReducedMotion = reduced;
}

export function setMockMobileMedia(matches: boolean) {
  mockIsMobileMedia = matches;
  const event = { matches, media: '(max-width: 768px)' } as MediaQueryListEvent;
  for (const listener of mediaListeners) {
    listener(event);
  }
}

class MockResizeObserver implements ResizeObserver {
  private callback: ResizeObserverCallback;
  private targets = new Set<Element>();

  constructor(callback: ResizeObserverCallback) {
    this.callback = callback;
  }

  observe(target: Element) {
    this.targets.add(target);
    const htmlEl = target as HTMLElement;
    const width = htmlEl.clientWidth > 0 ? htmlEl.clientWidth : mockViewportWidth;
    const height = htmlEl.clientHeight > 0 ? htmlEl.clientHeight : mockViewportHeight;
    const contentRect = {
      width,
      height,
      top: 0,
      left: 0,
      right: width,
      bottom: height,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    } as DOMRectReadOnly;

    this.callback(
      [
        {
          target,
          contentRect,
          borderBoxSize: [{ inlineSize: width, blockSize: height }],
          contentBoxSize: [{ inlineSize: width, blockSize: height }],
          devicePixelContentBoxSize: [{ inlineSize: width, blockSize: height }],
        },
      ],
      this,
    );
  }

  unobserve(target: Element) {
    this.targets.delete(target);
  }

  disconnect() {
    this.targets.clear();
  }
}

class MockIntersectionObserver implements IntersectionObserver {
  readonly root: Element | Document | null = null;
  readonly rootMargin: string = '0px';
  readonly scrollMargin: string = '0px';
  readonly thresholds: ReadonlyArray<number> = [0];

  observe() {}
  unobserve() {}
  disconnect() {}
  takeRecords(): IntersectionObserverEntry[] {
    return [];
  }
}

Object.defineProperty(window, 'ResizeObserver', {
  writable: true,
  configurable: true,
  value: MockResizeObserver,
});

Object.defineProperty(globalThis, 'ResizeObserver', {
  writable: true,
  configurable: true,
  value: MockResizeObserver,
});

Object.defineProperty(window, 'IntersectionObserver', {
  writable: true,
  configurable: true,
  value: MockIntersectionObserver,
});

Object.defineProperty(window, 'matchMedia', {
  writable: true,
  configurable: true,
  value: vi.fn((query: string): MediaQueryList => {
    const isMobileQuery = query.includes('max-width');
    return {
      matches: isMobileQuery
        ? mockIsMobileMedia
        : mockReducedMotion && query.includes('prefers-reduced-motion'),
      media: query,
      onchange: null,
      addListener: (cb: (e: MediaQueryListEvent) => void) => {
        if (isMobileQuery) mediaListeners.add(cb);
      },
      removeListener: (cb: (e: MediaQueryListEvent) => void) => {
        mediaListeners.delete(cb);
      },
      addEventListener: (_type: string, cb: EventListenerOrEventListenerObject) => {
        if (isMobileQuery && typeof cb === 'function') {
          mediaListeners.add(cb as (e: MediaQueryListEvent) => void);
        }
      },
      removeEventListener: (_type: string, cb: EventListenerOrEventListenerObject) => {
        if (typeof cb === 'function') {
          mediaListeners.delete(cb as (e: MediaQueryListEvent) => void);
        }
      },
      dispatchEvent: () => true,
    };
  }),
});

if (!Element.prototype.scrollIntoView) {
  Element.prototype.scrollIntoView = vi.fn();
}

beforeEach(() => {
  mockViewportWidth = 1200;
  mockViewportHeight = 528;
  mockIsMobileMedia = false;
  mediaListeners.clear();
  localStorage.clear();
});

afterEach(() => {
  cleanup();
});
