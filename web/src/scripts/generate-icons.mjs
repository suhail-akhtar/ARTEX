// Renders the brand mark into the icon files the browser and the README use:
// public/logo.svg, public/logo.png, public/logo.webp, src/app/icon.png and
// src/app/favicon.ico. The glyph and colours are read from src/config/brand.ts,
// so a rebrand edits that file and reruns: npm run generate:icons

// biome-ignore lint/correctness/noUndeclaredDependencies: sharp is installed with Next.js (its image optimizer); this script only runs in development.
import sharp from "sharp";

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const brand = readFileSync(`${root}src/config/brand.ts`, "utf8");

function field(re, what) {
  const m = re.exec(brand);
  if (!m) throw new Error(`brand.ts: no ${what}`);
  return m[1];
}

const name = field(/name:\s*"([^"]+)"/, "name");
const glyph = field(/markGlyph:\s*"([^"]+)"/, "markGlyph");
const from = field(/from:\s*"(#[0-9a-fA-F]{6})"/, "markColors.from");
const to = field(/to:\s*"(#[0-9a-fA-F]{6})"/, "markColors.to");
const glyphColor = field(/glyph:\s*"(#[0-9a-fA-F]{6})"/, "markColors.glyph");

// The same geometry as BrandMark: a 26-unit tile with radius 7 and the 24-unit
// glyph scaled to 15 units in the middle.
const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 26 26">
  <title>${name} logo</title>
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="${from}"/>
      <stop offset="1" stop-color="${to}"/>
    </linearGradient>
  </defs>
  <rect width="26" height="26" rx="7" fill="url(#g)"/>
  <path d="${glyph}" transform="translate(5.5 5.5) scale(0.625)" fill="${glyphColor}"/>
</svg>
`;

const png = (size) => sharp(Buffer.from(svg)).resize(size, size).png().toBuffer();

// An ICO file whose frames are PNG images (supported by every current browser).
function ico(frames) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(frames.length, 4);
  const entries = [];
  let offset = 6 + 16 * frames.length;
  for (const { size, data } of frames) {
    const e = Buffer.alloc(16);
    e.writeUInt8(size >= 256 ? 0 : size, 0);
    e.writeUInt8(size >= 256 ? 0 : size, 1);
    e.writeUInt8(0, 2);
    e.writeUInt8(0, 3);
    e.writeUInt16LE(1, 4);
    e.writeUInt16LE(32, 6);
    e.writeUInt32LE(data.length, 8);
    e.writeUInt32LE(offset, 12);
    offset += data.length;
    entries.push(e);
  }
  return Buffer.concat([header, ...entries, ...frames.map((f) => f.data)]);
}

writeFileSync(`${root}public/logo.svg`, svg);
writeFileSync(`${root}public/logo.png`, await png(512));
writeFileSync(
  `${root}public/logo.webp`,
  await sharp(Buffer.from(svg)).resize(512, 512).webp({ quality: 92 }).toBuffer(),
);
writeFileSync(`${root}src/app/icon.png`, await png(512));
const frames = [];
for (const size of [16, 32, 48]) frames.push({ size, data: await png(size) });
writeFileSync(`${root}src/app/favicon.ico`, ico(frames));
console.log(`icons written for ${name}`);
