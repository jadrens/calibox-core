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

const ReadingHeadingsContext = createContext<ReadingHeadingsState | undefined>(undefined);
const ReadingProgressValueContext = createContext<number | undefined>(undefined);
const ReadingProgressActionsContext = createContext<ReadingProgressActions | undefined>(undefined);

export function ReadingProgressProvider({ children }: { children: ReactNode }) {
  const [headings, setHeadings] = useState<Heading[]>([]);
  const [activeHeadingId, setActiveHeadingId] = useState<string | null>(null);
  const [readingProgress, setReadingProgress] = useState(0);
  const prevActiveHeadingIdRef = useRef<string | null>(null);

  useEffect(() => {
    const prev = prevActiveHeadingIdRef.current;
    prevActiveHeadingIdRef.current = activeHeadingId;
    if (activeHeadingId) {
      const newUrl = `${window.location.pathname}${window.location.search}#${encodeURIComponent(activeHeadingId)}`;
      window.history.replaceState(window.history.state, "", newUrl);
    } else if (prev !== null && window.location.hash) {
      const newUrl = `${window.location.pathname}${window.location.search}`;
      window.history.replaceState(window.history.state, "", newUrl);
    }
  }, [activeHeadingId]);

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
