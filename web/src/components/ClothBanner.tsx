// The verdict cloth: inline SVG using the design token fill classes.
// The banner is decorative; the verdict title carries the meaning.
import { clothLayers, type ClothState } from "./cloth";

const FILL_CLASSES: Record<string, string> = {
  ink: "fill-ink",
  intact: "fill-intact",
  "intact-field": "fill-intact-field",
  "line-strong": "fill-line-strong",
  term: "fill-term",
  leak: "fill-leak",
  canary: "fill-canary",
  "notice-field": "fill-notice-field",
};

export function Cloth({ state }: { state: ClothState }) {
  const layers = clothLayers(state, 10, 6, 16);
  return (
    <svg
      viewBox="0 0 160 96"
      width="160"
      height="96"
      aria-hidden="true"
      focusable="false"
      className="block h-auto w-full max-w-[160px]"
    >
      {layers.map((layer) => (
        <path
          key={layer.name}
          d={layer.d}
          className={FILL_CLASSES[layer.fill] ?? `fill-${layer.fill}`}
        />
      ))}
    </svg>
  );
}
