// The pixel squid, the AI analyst's mark. Same picture as
// hydrasentinel/pages/assistant.py SQUID: '#' ink, 'o' eye, '.' clear.
const SQUID = `
....####....
..########..
.##########.
############
############
##oo####oo##
##oo####oo##
############
.##########.
.##..##..##.
.##..##..##.
..#...#...#.
`;

function build(ink: string, eye: string): string {
  const rows = SQUID.trim().split("\n");
  const rects = rows.flatMap((row, y) =>
    [...row].map((px, x) => (px === "#" || px === "o")
      ? `<rect x="${x}" y="${y}" width="1" height="1" fill="${px === "#" ? ink : eye}"/>` : ""),
  ).join("");
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${rows[0].length} ${rows.length}" shape-rendering="crispEdges">${rects}</svg>`;
  return `data:image/svg+xml,${encodeURIComponent(svg)}`;
}

export const SQUID_INK = build("#171512", "#FFFCF2");
export const SQUID_LIGHT = build("#F6CF5C", "#171512");
