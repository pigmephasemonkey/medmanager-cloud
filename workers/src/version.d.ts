// The repository's VERSION file, bundled as text (wrangler.jsonc "rules").
declare module '*/VERSION' {
  const text: string;
  export default text;
}
