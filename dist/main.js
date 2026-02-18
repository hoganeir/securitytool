/**
 * Thin launcher: delegates to securitytool CLI (single entry point).
 * Run from repo: node securitytool/dist/cli.js <url> [--out report.json]
 */
import { spawn } from "child_process";
import path from "path";
import { fileURLToPath } from "url";
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cliPath = path.join(__dirname, "..", "..", "securitytool", "dist", "cli.js");
const url = process.argv[2];
if (!url) {
    console.error("Usage: node dist/main.js <url>");
    process.exit(1);
}
const child = spawn(process.execPath, [cliPath, url, "--out", "report.json"], {
    stdio: "inherit",
    cwd: process.cwd(),
});
child.on("close", (code) => {
    if (code === 0) {
        console.log("Report generated: report.json");
    }
    process.exit(code ?? 0);
});
