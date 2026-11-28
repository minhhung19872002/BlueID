import { useRef, type ReactNode } from "react";
import { Button } from "antd";

/** A real button that opens the file chooser (styled like every other button, keyboard and screen-reader friendly). */
export function FileButton({ accept, onFile, size, children }: { accept: string; onFile: (f: File) => void; size?: "small" | "middle"; children: ReactNode }) {
  const input = useRef<HTMLInputElement>(null);
  return (
    <>
      <Button size={size} onClick={() => input.current?.click()}>{children}</Button>
      <input ref={input} type="file" accept={accept} hidden aria-hidden="true" tabIndex={-1} onChange={(e) => {
        const f = e.target.files?.[0];
        if (f) onFile(f);
        e.target.value = "";
      }} />
    </>
  );
}
