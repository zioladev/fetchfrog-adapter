// Loads the compiled adapter under plain Node ESM, the way Vercel runs it.
// vitest's interop hides CommonJS named-export problems (e.g. `import { utils } from "ssh2"`),
// so this check imports the real compiled modules and exercises the SFTP config path.
import ssh2 from "ssh2";

const modules = ["api/observe.js", "src/config.js", "src/sftp.js", "src/observe.js", "src/net-guard.js"];
for (const m of modules) await import(new URL(`../.smoke/${m}`, import.meta.url));

const { loadConfig } = await import(new URL("../.smoke/src/config.js", import.meta.url));
const key = ssh2.utils.generateKeyPairSync("ed25519");
const cfg = loadConfig({
  FETCHFROG_ADAPTER_TOKEN: "x".repeat(32),
  FETCHFROG_ALLOWED_HOSTS: "example.com",
  FETCHFROG_SFTP_HOST: "35.226.179.117",
  FETCHFROG_SFTP_USER: "santa",
  FETCHFROG_SFTP_HOST_KEY_SHA256: "SHA256:" + "A".repeat(43),
  FETCHFROG_SFTP_PRIVATE_KEY_B64: Buffer.from(key.private).toString("base64"),
});
if (!cfg.sftp) throw new Error("SFTP config did not load");
console.log(`esm-smoke: ${modules.length} modules loaded under plain Node ESM, SFTP config parsed`);
