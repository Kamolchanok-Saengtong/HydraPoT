"use client";
// Renders a Plotly figure exactly as dcc.Graph does: the backend builds the
// figure with the Dash page's own code, this only draws it.
import { useEffect, useRef } from "react";

export type Figure = { data: object[]; layout: Record<string, unknown> };

const GRAPH_CONFIG = { displayModeBar: false, responsive: true };
const GEO_CONFIG = { ...GRAPH_CONFIG, scrollZoom: false, doubleClick: false as const };

export default function Plot({ figure, height, geo = false, onPoint }: {
  figure: Figure;
  height?: number;
  geo?: boolean;
  onPoint?: (label: string) => void;
}) {
  const el = useRef<HTMLDivElement>(null);
  useEffect(() => {
    let gone = false;
    const node = el.current;
    import("plotly.js-dist-min").then((Plotly) => {
      if (gone || !node) return;
      const layout = { ...figure.layout, ...(height ? { height } : {}) };
      Plotly.react(node, figure.data as Plotly.Data[], layout, geo ? GEO_CONFIG : GRAPH_CONFIG);
      if (onPoint) {
        const n = node as unknown as { removeAllListeners?: (e: string) => void; on: (e: string, f: (ev: { points: { x?: unknown; label?: unknown; location?: unknown }[] }) => void) => void };
        n.removeAllListeners?.("plotly_click");
        n.on("plotly_click", (ev) => {
          const p = ev.points[0];
          if (p) onPoint(String(p.label ?? p.location ?? p.x ?? ""));
        });
      }
    });
    return () => { gone = true; };
  }, [figure, height, geo, onPoint]);
  useEffect(() => () => {
    const node = el.current;
    if (node) import("plotly.js-dist-min").then((Plotly) => Plotly.purge(node));
  }, []);
  return <div ref={el} className="plot" style={height ? { height } : undefined} />;
}
