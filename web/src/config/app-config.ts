import { BRAND } from "@/config/brand";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: BRAND.name,
  version: packageJson.version,
  copyright: `© ${currentYear}, ${BRAND.name}.`,
  meta: {
    title: BRAND.title,
    description: BRAND.description,
  },
};
