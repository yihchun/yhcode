import * as NodeCrypto from "node:crypto";
import * as NodeHttp from "node:http";
import * as NodeTls from "node:tls";

const OID_CN = [0x55, 0x04, 0x03];
const OID_ECDSA_SHA256 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_KEY_USAGE = [0x55, 0x1d, 0x0f];
const OID_BASIC_CONSTRAINTS = [0x55, 0x1d, 0x13];
const OID_EXT_KEY_USAGE = [0x55, 0x1d, 0x25];
const OID_SERVER_AUTH = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

function derLength(length) {
  if (length < 0x80) return Buffer.from([length]);
  const octets = [];
  let value = length;
  while (value > 0) {
    octets.unshift(value & 0xff);
    value >>>= 8;
  }
  return Buffer.from([0x80 | octets.length, ...octets]);
}

function derTlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

const derSeq = (...items) => derTlv(0x30, Buffer.concat(items));
const derSet = (...items) => derTlv(0x31, Buffer.concat(items));
const derOid = (bytes) => derTlv(0x06, Buffer.from(bytes));
const derUtf8 = (value) => derTlv(0x0c, Buffer.from(value, "utf8"));
const derTrue = () => derTlv(0x01, Buffer.from([0xff]));
const derOctet = (value) => derTlv(0x04, value);
const derBits = (value, unused = 0) => derTlv(0x03, Buffer.concat([Buffer.from([unused]), value]));

function derInt(value) {
  let trimmed = value;
  while (trimmed.length > 1 && trimmed[0] === 0 && (trimmed[1] & 0x80) === 0) {
    trimmed = trimmed.subarray(1);
  }
  if ((trimmed[0] & 0x80) !== 0) {
    trimmed = Buffer.concat([Buffer.from([0x00]), trimmed]);
  }
  return derTlv(0x02, trimmed);
}

function generateEphemeralP256Cert() {
  const keyPair = NodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const sigAlg = derSeq(derOid(OID_ECDSA_SHA256));
  const version = derTlv(0xa0, derInt(Buffer.from([0x02])));
  const serialBytes = NodeCrypto.randomBytes(16);
  serialBytes[0] = (serialBytes[0] & 0x7f) | 0x01;
  const serial = derInt(serialBytes);
  const subject = derSeq(derSet(derSeq(derOid(OID_CN), derUtf8("yhcode-device-hub"))));
  const validity = derSeq(
    derTlv(0x17, Buffer.from("000101000000Z", "ascii")),
    derTlv(0x18, Buffer.from("99991231235959Z", "ascii")),
  );
  const spki = keyPair.publicKey.export({ format: "der", type: "spki" });
  const basicConstraints = derSeq(
    derOid(OID_BASIC_CONSTRAINTS),
    derTrue(),
    derOctet(derSeq(derTrue())),
  );
  const keyUsage = derSeq(
    derOid(OID_KEY_USAGE),
    derTrue(),
    derOctet(derBits(Buffer.from([0x84]), 2)),
  );
  const extKeyUsage = derSeq(derOid(OID_EXT_KEY_USAGE), derOctet(derSeq(derOid(OID_SERVER_AUTH))));
  const extensions = derTlv(0xa3, derSeq(basicConstraints, keyUsage, extKeyUsage));
  const tbs = derSeq(version, serial, sigAlg, subject, validity, subject, spki, extensions);
  const signature = NodeCrypto.sign("sha256", tbs, keyPair.privateKey);
  const certDer = derSeq(tbs, sigAlg, derBits(signature));
  const certDerBase64 = certDer.toString("base64");
  const lines = certDerBase64.match(/.{1,64}/g) ?? [];
  const certPem = `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
  const privateKeyPem = keyPair.privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const pin = `sha256:${NodeCrypto.createHash("sha256").update(certDer).digest("base64url")}`;
  return { alg: "p256", certDerBase64, certPem, privateKeyPem, pin };
}

function selectEcdhCurve() {
  for (const curve of ["X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768", "X25519MLKEM768"]) {
    try {
      NodeTls.createSecureContext({
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
        ecdhCurve: curve,
      });
      return curve;
    } catch {}
  }
  throw new Error("Node runtime lacks hybrid post-quantum TLS key exchange for device hub.");
}

const identity = generateEphemeralP256Cert();
const tlsOptions = {
  minVersion: "TLSv1.3",
  maxVersion: "TLSv1.3",
  handshakeTimeout: 10_000,
  ecdhCurve: selectEcdhCurve(),
  ciphers: "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
  cert: identity.certPem,
  key: identity.privateKeyPem,
  ticketKeys: NodeCrypto.randomBytes(48),
};

const wrappedServers = new WeakSet();
const originalListen = NodeHttp.Server.prototype.listen;

NodeHttp.Server.prototype.listen = function (...args) {
  if (!(this instanceof NodeTls.Server) && !wrappedServers.has(this)) {
    wrappedServers.add(this);
    const httpServer = this;
    const httpConnectionListeners = httpServer.listeners("connection").slice();
    httpServer.removeAllListeners("connection");
    const dispatchToHttp = (socket) => {
      for (const listener of httpConnectionListeners) {
        listener.call(httpServer, socket);
      }
    };
    const tlsServer = NodeTls.createServer(tlsOptions, (tlsSocket) => {
      tlsSocket.on("error", () => {});
      dispatchToHttp(tlsSocket);
    });
    tlsServer.on("tlsClientError", (_error, tlsSocket) => {
      tlsSocket.destroy();
    });
    httpServer.on("connection", (rawSocket) => {
      if (rawSocket.destroyed) return;
      rawSocket.allowHalfOpen = false;
      tlsServer.emit("connection", rawSocket);
    });
    httpServer.once("close", () => {
      tlsServer.close();
    });
    httpServer.once("listening", () => {
      process.stdout.write(
        `YHCODE_HUB_TLS_PIN=${JSON.stringify({
          alg: identity.alg,
          pin: identity.pin,
          certDerBase64: identity.certDerBase64,
        })}\n`,
      );
    });
  }
  return Reflect.apply(originalListen, this, args);
};
