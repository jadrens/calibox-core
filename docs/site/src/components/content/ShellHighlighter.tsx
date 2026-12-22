import { tokenizeShell } from "./tokenizers/shell";

/** Colours come from the `.code-token-*` rules in CodeBlock. */
export default function ShellHighlighter({ code }: { code: string }) {
  return (
    <>
      {tokenizeShell(code).map((token, index) => (
        <span key={index} className={`code-token code-token-${token.type}`}>
          {token.text}
        </span>
      ))}
    </>
  );
}
