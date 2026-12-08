import { describe, expect, it } from "vitest";
import ssh2 from "ssh2";
import { ConfigError, loadConfig, loadSftpConfig } from "../src/config.js";
import { isPublicAddress, resolvePublic } from "../src/net-guard.js";
import { ENV } from "./helpers.js";

const { utils } = ssh2;

const ed = utils.generateKeyPairSync("ed25519");
const b64 = (s: string) => Buffer.from(s).toString("base64");
const PIN = "SHA256:tqRRTgQXAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

const SFTP_ENV = {
  FETCHFROG_SFTP_HOST: "sftp.example.com",
  FETCHFROG_SFTP_USER: "fetchfrog",
  FETCHFROG_SFTP_HOST_KEY_SHA256: PIN,
  FETCHFROG_SFTP_PRIVATE_KEY_B64: b64(ed.private),
};

function configError(env: Record<string, string | undefined>): ConfigError {
  try {
    loadSftpConfig(env);
  } catch (err) {
    if (err instanceof ConfigError) return err;
    throw err;
  }
  throw new Error("expected a ConfigError");
}

describe("sftp config", () => {
  it("is off (null) when none of its variables are set", () => {
    expect(loadConfig(ENV).sftp).toBeNull();
  });

  it("loads a full configuration with port 22 by default", () => {
    const cfg = loadSftpConfig(SFTP_ENV)!;
    expect(cfg).toMatchObject({ host: "sftp.example.com", port: 22, username: "fetchfrog", hostKeySha256: PIN });
    expect(cfg.privateKey.toString()).toContain("BEGIN OPENSSH PRIVATE KEY");
  });

  it("accepts the fingerprint without the SHA256: prefix and tolerates line breaks in the base64", () => {
    const b = b64(ed.private);
    const cfg = loadSftpConfig({
      ...SFTP_ENV,
      FETCHFROG_SFTP_HOST_KEY_SHA256: PIN.slice(7),
      FETCHFROG_SFTP_PRIVATE_KEY_B64: `${b.slice(0, 70)}\n${b.slice(70)} `,
    })!;
    expect(cfg.hostKeySha256).toBe(PIN);
  });

  it("fails closed when only some variables are set", () => {
    const err = configError({ FETCHFROG_SFTP_HOST: "sftp.example.com" });
    expect(err.message).toContain("FETCHFROG_SFTP_HOST_KEY_SHA256");
    expect(() => loadConfig({ ...ENV, FETCHFROG_SFTP_HOST: "sftp.example.com" })).toThrow(ConfigError);
  });

  it.each([
    ["a fingerprint of the wrong length", { FETCHFROG_SFTP_HOST_KEY_SHA256: "SHA256:short" }],
    ["an MD5-style fingerprint", { FETCHFROG_SFTP_HOST_KEY_SHA256: "MD5:aa:bb:cc" }],
    ["a host with a scheme", { FETCHFROG_SFTP_HOST: "sftp://sftp.example.com" }],
    ["a host with a port", { FETCHFROG_SFTP_HOST: "sftp.example.com:22" }],
    ["a bad port", { FETCHFROG_SFTP_PORT: "70000" }],
    ["base64 that isn't a key", { FETCHFROG_SFTP_PRIVATE_KEY_B64: b64("hello") }],
    ["the public key instead of the private key", { FETCHFROG_SFTP_PRIVATE_KEY_B64: b64(ed.public) }],
    [
      "an RSA key",
      { FETCHFROG_SFTP_PRIVATE_KEY_B64: b64(utils.generateKeyPairSync("rsa", { bits: 2048 }).private) },
    ],
    [
      "a passphrase-protected key",
      {
        FETCHFROG_SFTP_PRIVATE_KEY_B64: b64(
          utils.generateKeyPairSync("ed25519", { passphrase: "secret", cipher: "aes256-ctr", rounds: 4 }).private,
        ),
      },
    ],
  ])("rejects %s", (_name, override) => {
    configError({ ...SFTP_ENV, ...override });
  });

  it("returns no text directories unless FETCHFROG_SFTP_TEXT_DIRS is set", () => {
    expect(loadSftpConfig(SFTP_ENV)!.textDirs).toEqual([]);
    expect(loadSftpConfig({ ...SFTP_ENV, FETCHFROG_SFTP_TEXT_DIRS: " " })!.textDirs).toEqual([]);
  });

  it("normalises text directories: trims, adds the trailing slash, drops repeats", () => {
    const cfg = loadSftpConfig({ ...SFTP_ENV, FETCHFROG_SFTP_TEXT_DIRS: " /lists , /lists/, /archive/2026/ " })!;
    expect(cfg.textDirs).toEqual(["/lists/", "/archive/2026/"]);
  });

  it.each([
    ["the whole server", "/"],
    ["a relative directory", "lists/"],
    ["a .. segment", "/lists/../"],
    ["a . segment", "/./lists/"],
    ["an empty segment", "//lists/"],
    ["odd characters", "/lists*/"],
  ])("refuses FETCHFROG_SFTP_TEXT_DIRS naming %s", (_name, dirs) => {
    configError({ ...SFTP_ENV, FETCHFROG_SFTP_TEXT_DIRS: dirs });
  });

  it("ignores FETCHFROG_SFTP_TEXT_DIRS when SFTP itself is off", () => {
    expect(loadConfig({ ...ENV, FETCHFROG_SFTP_TEXT_DIRS: "/lists/" }).sftp).toBeNull();
  });

  it("never puts key material in an error message", () => {
    const keyB64 = b64(utils.generateKeyPairSync("rsa", { bits: 2048 }).private);
    const err = configError({ ...SFTP_ENV, FETCHFROG_SFTP_PRIVATE_KEY_B64: keyB64 });
    expect(err.message).not.toContain(keyB64.slice(40, 80));
    expect(err.message).not.toContain("PRIVATE KEY-----\n");
  });
});

describe("address guard", () => {
  it.each(["34.0.0.1", "8.8.8.8", "2606:4700:4700::1111"])("allows public %s", (a) => {
    expect(isPublicAddress(a)).toBe(true);
  });

  it.each([
    "127.0.0.1",
    "10.1.2.3",
    "172.20.0.1",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "::1",
    "fd00::1",
    "fe80::1",
    "::ffff:127.0.0.1",
    "not-an-ip",
  ])("refuses %s", (a) => {
    expect(isPublicAddress(a)).toBe(false);
  });

  it("uses an IP literal as-is without a DNS lookup", async () => {
    const lookup = async () => {
      throw new Error("should not be called");
    };
    await expect(resolvePublic("34.0.0.1", lookup)).resolves.toBe("34.0.0.1");
  });

  it("prefers IPv4 and refuses if any answer is private", async () => {
    await expect(resolvePublic("h", async () => ["2606:4700::1", "34.0.0.1"])).resolves.toBe("34.0.0.1");
    await expect(resolvePublic("h", async () => ["34.0.0.1", "127.0.0.1"])).rejects.toThrow(/non-public/);
    await expect(resolvePublic("h", async () => [])).rejects.toThrow(/did not resolve/);
  });
});
