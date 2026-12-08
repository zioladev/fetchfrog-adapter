/**
 * A real, in-process SSH/SFTP server for tests (ssh2's Server), bound to 127.0.0.1.
 * Serves files from memory and can be told to misbehave: lie about sizes, drop the
 * connection mid-read, stall, or present a non-ed25519 host key.
 */
import { timingSafeEqual } from "node:crypto";
import net from "node:net";
import ssh2, { type ParsedKey } from "ssh2";
import type { SftpDeps } from "../src/sftp.js";

const { Server, utils } = ssh2;

const { STATUS_CODE } = utils.sftp;

export interface ServedFile {
  content: Buffer;
  /** Size reported by FSTAT. Defaults to content length. */
  reportedSize?: number;
  /** Send this many bytes, then cut the connection. */
  dropAfter?: number;
  /** Never answer READ requests. */
  stall?: boolean;
  /** Report as a directory instead of a regular file. */
  directory?: boolean;
}

export interface TestServer {
  port: number;
  authAttempts: number;
  /** Paths the client actually opened. */
  opened: string[];
  deps: SftpDeps;
  connectCalls: string[];
  close(): Promise<void>;
}

const sameBytes = (a: Buffer, b: Buffer) => a.length === b.length && timingSafeEqual(a, b);

export function keyPair(type: "ed25519" | "ecdsa" = "ed25519") {
  const k =
    type === "ed25519" ? utils.generateKeyPairSync("ed25519") : utils.generateKeyPairSync("ecdsa", { bits: 256 });
  return { privateKey: k.private, publicKey: k.public };
}

export async function startServer(opts: {
  hostKey: string;
  clientPublicKey: string;
  files: Record<string, ServedFile>;
}): Promise<TestServer> {
  const allowed = utils.parseKey(opts.clientPublicKey) as ParsedKey;
  const state = { authAttempts: 0, opened: [] as string[] };

  const server = new Server({ hostKeys: [opts.hostKey] }, (client) => {
    client.on("error", () => {});
    client.on("authentication", (ctx) => {
      state.authAttempts++;
      if (
        ctx.method === "publickey" &&
        ctx.username === "fetchfrog" &&
        ctx.key.algo === allowed.type &&
        sameBytes(ctx.key.data, allowed.getPublicSSH())
      ) {
        if (ctx.signature && allowed.verify(ctx.blob!, ctx.signature, ctx.hashAlgo) !== true) return ctx.reject();
        return ctx.accept();
      }
      ctx.reject(["publickey"]);
    });
    client.on("ready", () => {
      client.on("session", (acceptSession) => {
        const session = acceptSession();
        session.on("sftp", (acceptSftp) => {
          const sftp = acceptSftp();
          const handles = new Map<string, { path: string; file: ServedFile; sent: number }>();
          let next = 0;
          sftp.on("OPEN", (reqid, filename) => {
            state.opened.push(filename);
            const file = opts.files[filename];
            if (!file) return sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
            const h = Buffer.alloc(4);
            h.writeUInt32BE(next++);
            handles.set(h.toString("hex"), { path: filename, file, sent: 0 });
            sftp.handle(reqid, h);
          });
          sftp.on("FSTAT", (reqid, handle) => {
            const entry = handles.get(handle.toString("hex"));
            if (!entry) return sftp.status(reqid, STATUS_CODE.FAILURE);
            const { file } = entry;
            sftp.attrs(reqid, {
              mode: (file.directory ? 0o040000 : 0o100000) | 0o644,
              size: file.reportedSize ?? file.content.length,
              uid: 0,
              gid: 0,
              atime: 0,
              mtime: 0,
            });
          });
          sftp.on("READ", (reqid, handle, offset, length) => {
            const entry = handles.get(handle.toString("hex"));
            if (!entry) return sftp.status(reqid, STATUS_CODE.FAILURE);
            const { file } = entry;
            if (file.stall) return;
            if (file.dropAfter !== undefined && entry.sent >= file.dropAfter) {
              client.end();
              return;
            }
            if (offset >= file.content.length) return sftp.status(reqid, STATUS_CODE.EOF);
            let end = Math.min(offset + length, file.content.length);
            if (file.dropAfter !== undefined) end = Math.min(end, Math.max(offset + 1, file.dropAfter));
            const chunk = file.content.subarray(offset, end);
            entry.sent += chunk.length;
            sftp.data(reqid, chunk);
          });
          sftp.on("CLOSE", (reqid, handle) => {
            handles.delete(handle.toString("hex"));
            sftp.status(reqid, STATUS_CODE.OK);
          });
        });
      });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as net.AddressInfo).port;
  const connectCalls: string[] = [];

  return {
    port,
    get authAttempts() {
      return state.authAttempts;
    },
    opened: state.opened,
    connectCalls,
    // Production code refuses loopback, so the fake DNS answer is a public-looking
    // address and connect() quietly dials the local test server instead.
    deps: {
      lookup: async () => ["34.0.0.1"],
      connect: (address, p) => {
        connectCalls.push(`${address}:${p}`);
        return net.connect({ host: "127.0.0.1", port });
      },
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
