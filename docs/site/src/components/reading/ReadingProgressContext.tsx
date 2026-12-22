"use client";

import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import type { Heading } from "./headings";

export type { Heading } from "./headings";

interface ReadingHeadingsState {
  headings: Heading[];
  activeHeadingId: string | null;
}

interface ReadingProgressActions {
  setHeadings: (headings: Heading[]) => void;
  setActiveHeadingId: (id: string | null) => void;
  setReadingProgress: (progress: number) => void;
}

const URL_UPDATE_DELAY_MS = 200;

const ReadingHeadingsContext = createContext<ReadingHeadingsState | undefined>(undefined);
const ReadingProgressValueContext = createContext<number | undefined>(undefined);
const ReadingProgressActionsContext = createContext<ReadingProgressActions | undefined>(undefined);

export function ReadingProgressProvider({ children }: { children: ReactNode }) {
  const [headings, setHeadings] = useState<Heading[]>([]);
  const [activeHeadingId, setActiveHeadingId] = useState<string | null>(null);
  const [readingProgress, setReadingProgress] = useState(0);
  // The page title is the page itself, so it gets no hash in the address bar.
  const hashId = activeHeadingId === headings[0]?.id ? null : activeHeadingId;
  const prevActiveHeadingIdRef = useRef<string | null>(null);

  // Rewriting the URL during a smooth scroll cancels the scroll, so wait until it has stopped.
  useEffect(() => {
    const updateUrl = () => {
      const prev = prevActiveHeadingIdRef.current;
      prevActiveHeadingIdRef.current = hashId;
      const hash = hashId ? `#${encodeURIComponent(hashId)}` : "";
      if (hash === window.location.hash || (!hashId && prev === null)) return;
      window.history.replaceState(
        window.history.state,
        "",
        `${window.location.pathname}${window.location.search}${hash}`,
      );
    };
    let timer = setTimeout(updateUrl, URL_UPDATE_DELAY_MS);
    const onScroll = () => {
      clearTimeout(timer);
      timer = setTimeout(updateUrl, URL_UPDATE_DELAY_MS);
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => {
      window.removeEventListener("scroll", onScroll);
      clearTimeout(timer);
    };
  }, [hashId]);

  const headingState = useMemo(() => ({ headings, activeHeadingId }), [headings, activeHeadingId]);
  const actions = useMemo(() => ({ setHeadings, setActiveHeadingId, setReadingProgress }), []);

  return (
    <ReadingProgressActionsContext.Provider value={actions}>
      <ReadingHeadingsContext.Provider value={headingState}>
        <ReadingProgressValueContext.Provider value={readingProgress}>
          {children}
        </ReadingProgressValueContext.Provider>
      </ReadingHeadingsContext.Provider>
    </ReadingProgressActionsContext.Provider>
  );
}

function requireContext<T>(value: T | undefined): T {
  if (value === undefined) {
    throw new Error("Reading progress hooks must be used within ReadingProgressProvider");
  }
  return value;
}

export function useReadingHeadings() {
  return requireContext(useContext(ReadingHeadingsContext));
}

export function useReadingProgressActions() {
  return requireContext(useContext(ReadingProgressActionsContext));
}

export function useReadingProgressValue() {
  return requireContext(useContext(ReadingProgressValueContext));
}
