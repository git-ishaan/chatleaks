// Builds the test suite's fake home folder (fake secrets, every agent's file layout) and prints its paths.
// Used by scripts/examples.sh. Requires `npm run build`.
import { buildHome } from "../dist/test/helpers.js";

const platform = process.platform === "win32" ? "win32" : process.platform === "darwin" ? "darwin" : "linux";
const h = buildHome(platform);
process.stdout.write(JSON.stringify({ home: h.home, cwd: h.cwd }));
