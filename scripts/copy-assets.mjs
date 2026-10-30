// tsc doesn't copy JSON next to compiled code; the rules file is loaded at runtime from dist/src/rules.
import { copyFileSync, mkdirSync } from "node:fs";

mkdirSync(new URL("../dist/src/rules/", import.meta.url), { recursive: true });
copyFileSync(new URL("../src/rules/gitleaks.json", import.meta.url), new URL("../dist/src/rules/gitleaks.json", import.meta.url));
